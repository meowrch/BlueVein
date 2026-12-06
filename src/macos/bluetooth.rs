//! macOS Bluetooth backend.
//!
//! Device names and addresses come from `system_profiler`; pairing keys come
//! from the System keychain (macOS 12+) or the legacy bluetoothd plist
//! (10.13-11). Keys of an already paired device are replaced in place. A
//! Classic bond that exists only in the shared configuration can also be
//! imported: bluetoothd rebuilds its device list from the `MobileBluetooth`
//! keychain items at startup, so writing the item plus a restart creates the
//! bond. A dual-mode record is imported as Classic only: the LE half is
//! skipped with a warning. LE pairing creation is not implemented — it needs
//! the private `paired.db` database — and an LE-only record is refused
//! explicitly.
//!
//! Snapshot completeness is part of the [trait](BluetoothManager) contract:
//! `get_devices` fails instead of returning a partial list when one device's
//! keys cannot be read, when a controller has no usable address, or when an
//! empty device list cannot be proven to mean "nothing is paired" (Bluetooth
//! off / an unknown controller state). The monitor publishes deletion markers
//! from snapshots, so a silently shortened list would make Windows/Linux drop
//! a live bond.
//!
//! `remove_device` deletes only the BlueVein key material (keychain items or
//! plist records). A system-level unpair — `paired.db`, IOBluetooth device
//! list — is deliberately not performed: macOS keeps the device listed until
//! bluetoothd restarts/reboots with the keys gone or the user unpairs it.

use crate::bluetooth::{
    is_valid_mac_hex, normalize_mac, useful_device_name, BluetoothDevice, BluetoothManager,
};
use crate::log;
use std::collections::HashSet;
use std::error::Error;
use std::io::Cursor;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::keychain::{
    decode_secret_output, parse_dump_keychain_accounts, parse_secret_bytes, CLASSIC_SERVICE,
    SECURITY, SYSTEM_KEYCHAIN,
};
use super::store::{self, KeyStore, StorageKind};
use super::system::{self, AdapterInfo, DeviceInfo, RestartOutcome, SipStatus};

/// `system::bluetooth_report` exposes only the parsed adapter list, so the
/// power state is read from the same report (or with a second
/// `system_profiler` invocation when it is absent, e.g. a fallback adapter).
const SYSTEM_PROFILER: &str = "/usr/sbin/system_profiler";

/// LE bonds need a row in the private `paired.db`; writing keychain items
/// alone does not make bluetoothd treat the device as paired.
const LE_CREATION_UNSUPPORTED: &str =
    "LE pairing creation is not supported yet (requires paired.db integration)";

/// Warning logged when the LE half of a dual-mode import is skipped. Kept as a
/// function so the exact wording is covered by a test.
fn le_import_warning(address: &str) -> String {
    format!(
        "LE pairing for {address} is not supported yet; imported classic key only (requires paired.db integration)"
    )
}

/// The adapter fields the manager needs. Keeping a local copy means the
/// infrastructure layer can extend `system::AdapterInfo` without changing this
/// backend.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Controller {
    address: Option<String>,
    state: Option<String>,
    devices: Vec<DeviceInfo>,
}

impl From<AdapterInfo> for Controller {
    fn from(adapter: AdapterInfo) -> Self {
        Self {
            address: adapter.address,
            state: adapter.state,
            devices: adapter.devices,
        }
    }
}

struct CachedReport {
    taken: Instant,
    adapters: Vec<Controller>,
}

/// Three-valued controller power state. `Unknown` is treated conservatively:
/// an empty device list is then refused instead of being reported as "no
/// devices".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PowerState {
    On,
    Off,
    Unknown,
}

/// The system calls the manager needs. Production uses [`SystemCommands`];
/// tests substitute a fake so no real `system_profiler` or `security` runs.
trait MacosProbe: Send {
    fn bluetooth_report(&self) -> Result<Vec<Controller>, Box<dyn Error>>;
    /// `controller_properties.controller_state` (`attrib_on`/`attrib_off`).
    fn controller_state(&self) -> Result<Option<String>, Box<dyn Error>>;
    /// Adapter addresses recovered from classic keychain items (`LocalAddress`).
    fn classic_adapter_addresses(&self) -> Result<Vec<String>, Box<dyn Error>>;
    fn restart_bluetooth(&self) -> RestartOutcome;
    /// Current SIP state (`csrutil status`).
    fn sip_status(&self) -> SipStatus;
    /// Stop bluetoothd and wait until the process is gone.
    fn stop_bluetoothd(&self) -> Result<(), Box<dyn Error>>;
    /// Whether a bluetoothd process is running right now.
    fn bluetoothd_is_running(&self) -> Result<bool, Box<dyn Error>>;
    /// Surface the reboot requirement. Production only logs it in the caller;
    /// tests record the event to verify the order of the apply procedure.
    fn announce_reboot_required(&self, _message: &str) {}
}

/// Polling backend for macOS.
pub struct MacosBluetoothManager {
    store: Box<dyn KeyStore>,
    probe: Box<dyn MacosProbe>,
    report: Mutex<Option<CachedReport>>,
    power: Mutex<Option<(Instant, PowerState)>>,
    pending_restart: bool,
    pending_reboot: bool,
    /// bluetoothd was stopped for a legacy plist write in this session.
    legacy_stopped: bool,
}

impl MacosBluetoothManager {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            store: store::select_store()?,
            probe: Box::new(SystemCommands),
            report: Mutex::new(None),
            power: Mutex::new(None),
            pending_restart: false,
            pending_reboot: false,
            legacy_stopped: false,
        })
    }

    #[cfg(test)]
    fn for_test(store: Box<dyn KeyStore>, probe: Box<dyn MacosProbe>) -> Self {
        Self {
            store,
            probe,
            report: Mutex::new(None),
            power: Mutex::new(None),
            pending_restart: false,
            pending_reboot: false,
            legacy_stopped: false,
        }
    }

    /// Before writing to the legacy plist, stop bluetoothd and keep it
    /// stopped: it (and cfprefsd) otherwise overwrite the file. Stopping a
    /// protected daemon needs SIP disabled on 10.13-11, so without that the
    /// write is refused instead of being silently rolled back later.
    fn prepare_local_write(&mut self) -> Result<(), Box<dyn Error>> {
        if self.store.storage_kind() != StorageKind::Plist {
            return Ok(());
        }
        if self.legacy_stopped {
            // launchd (KeepAlive) may have started bluetoothd again between
            // two writes; never let it run while the plist is being replaced.
            if self.probe.bluetoothd_is_running()? {
                return Err(
                    "bluetoothd was restarted by launchd before the legacy pairing keys were written; turn Bluetooth off (or reboot), then run BlueVein again"
                        .into(),
                );
            }
            return Ok(());
        }
        match self.probe.sip_status() {
            SipStatus::Disabled => {}
            status => {
                return Err(format!(
                    "Writing pairing keys to the legacy bluetoothd preferences on macOS 10.13-11 requires System Integrity Protection to be disabled and a reboot (SIP: {status:?}); reading and exporting keys works with SIP enabled. Disable SIP in Recovery, reboot, run BlueVein again, then reboot once more before turning Bluetooth on"
                )
                .into())
            }
        }
        self.probe.stop_bluetoothd()?;
        if self.probe.bluetoothd_is_running()? {
            return Err(
                "bluetoothd did not stop; refusing to write the legacy pairing preferences while it is running (turn Bluetooth off or reboot, then retry)"
                    .into(),
            );
        }
        self.legacy_stopped = true;
        Ok(())
    }

    /// Record how a successful store write must be activated.
    fn finish_local_write(&mut self) {
        if self.store.storage_kind() == StorageKind::Plist {
            // Never restart bluetoothd here: it would rewrite the preferences
            // from its in-memory copy before the reboot.
            self.pending_reboot = true;
        } else {
            self.pending_restart = true;
        }
    }

    /// A cached snapshot of `system_profiler`. Missing controller addresses are
    /// filled from the classic keychain `LocalAddress` when that is
    /// unambiguous (one addressless controller, one candidate).
    fn report(&self) -> Result<Vec<Controller>, Box<dyn Error>> {
        let mut guard = self
            .report
            .lock()
            .map_err(|_| "macOS Bluetooth report cache is poisoned")?;
        if let Some(cached) = guard.as_ref() {
            // While the legacy plist is being written, bluetoothd is stopped;
            // reuse the snapshot taken before the batch instead of asking a
            // stopped stack for a fresh report.
            if cached.taken.elapsed() < Duration::from_secs(1) || self.legacy_stopped {
                return Ok(cached.adapters.clone());
            }
        }
        let mut adapters = match self.probe.bluetooth_report() {
            Ok(adapters) => adapters,
            Err(error) => {
                if self.power_state() == PowerState::Off {
                    return Err(bluetooth_off_error());
                }
                // The report itself is unavailable. The adapter address can
                // still come from a classic keychain item, but get_devices has
                // no device source and will fail loudly instead of returning
                // an empty list.
                let fallback = self.fallback_adapters();
                if fallback.is_empty() {
                    return Err(error);
                }
                log!(
                    "[BlueVein] system_profiler failed ({}); using {} classic LocalAddress value(s) from the System keychain",
                    error,
                    fallback.len()
                );
                fallback
            }
        };
        self.resolve_adapter_addresses(&mut adapters);
        *guard = Some(CachedReport {
            taken: Instant::now(),
            adapters: adapters.clone(),
        });
        Ok(adapters)
    }

    /// Build adapters from classic `LocalAddress` values when `system_profiler`
    /// cannot be read at all.
    fn fallback_adapters(&self) -> Vec<Controller> {
        let addresses = match self.probe.classic_adapter_addresses() {
            Ok(addresses) => addresses,
            Err(error) => {
                log!(
                    "[BlueVein] Cannot read a classic LocalAddress fallback from the System keychain: {}",
                    error
                );
                return Vec::new();
            }
        };
        let mut seen = HashSet::new();
        addresses
            .into_iter()
            .map(|address| normalize_mac(&address))
            .filter(|address| valid_mac(address) && seen.insert(address.clone()))
            .map(|address| Controller {
                address: Some(address),
                state: None,
                devices: Vec::new(),
            })
            .collect()
    }

    /// Fill a missing `controller_address`. Keys of different adapters cannot
    /// be mapped to each other, so only the unambiguous single-controller case
    /// is resolved; anything else is left missing and reported by
    /// `get_adapters`.
    fn resolve_adapter_addresses(&self, adapters: &mut [Controller]) {
        let missing: Vec<usize> = adapters
            .iter()
            .enumerate()
            .filter(|(_, adapter)| adapter.address.as_deref().is_none_or(|address| !valid_mac(address)))
            .map(|(index, _)| index)
            .collect();
        if missing.is_empty() {
            return;
        }
        let raw = match self.probe.classic_adapter_addresses() {
            Ok(addresses) => addresses,
            Err(error) => {
                log!(
                    "[BlueVein] Cannot read the classic LocalAddress fallback from the System keychain: {}",
                    error
                );
                return;
            }
        };
        let mut known: HashSet<String> = adapters
            .iter()
            .filter_map(|adapter| adapter.address.as_deref())
            .map(normalize_mac)
            .collect();
        let candidates: Vec<String> = raw
            .into_iter()
            .map(|address| normalize_mac(&address))
            .filter(|address| valid_mac(address) && known.insert(address.clone()))
            .collect();
        if missing.len() == 1 && candidates.len() == 1 {
            let Some(address) = candidates.into_iter().next() else {
                return;
            };
            log!(
                "[BlueVein] Using classic keychain LocalAddress {} as the Bluetooth controller address (system_profiler omitted controller_address)",
                address
            );
            adapters[missing[0]].address = Some(address);
        } else if !candidates.is_empty() {
            log!(
                "[BlueVein] system_profiler omitted controller_address for {} controller(s) and {} LocalAddress candidate(s) were found; cannot map them safely",
                missing.len(),
                candidates.len()
            );
        }
    }

    fn power_state(&self) -> PowerState {
        let mut guard = match self.power.lock() {
            Ok(guard) => guard,
            Err(_) => return PowerState::Unknown,
        };
        if let Some((taken, state)) = guard.as_ref() {
            let ttl = if *state == PowerState::Unknown {
                // Do not run a failing helper once per second.
                Duration::from_secs(60)
            } else {
                Duration::from_secs(1)
            };
            if taken.elapsed() < ttl {
                return *state;
            }
        }
        let state = match self.probe.controller_state() {
            Ok(state) => power_state_from(state.as_deref()),
            Err(error) => {
                log!(
                    "[BlueVein] Cannot read the Bluetooth controller state: {}",
                    error
                );
                PowerState::Unknown
            }
        };
        *guard = Some((Instant::now(), state));
        state
    }

    fn adapter(&self, adapter_mac: &str) -> Result<Option<Controller>, Box<dyn Error>> {
        let normalized = normalize_mac(adapter_mac);
        Ok(self.report()?.into_iter().find(|adapter| {
            adapter
                .address
                .as_deref()
                .map(normalize_mac)
                .is_some_and(|address| address == normalized)
        }))
    }

    fn missing_adapter_error(&self, adapter_mac: &str) -> Box<dyn Error> {
        if self.power_state() == PowerState::Off {
            return bluetooth_off_error();
        }
        format!(
            "Bluetooth adapter {} is not present in the current system_profiler report",
            adapter_mac
        )
        .into()
    }
}

impl BluetoothManager for MacosBluetoothManager {
    fn platform_id(&self) -> &'static str {
        "macos"
    }

    fn choose_shared_name(
        &self,
        local: &BluetoothDevice,
        shared: &BluetoothDevice,
    ) -> Option<String> {
        // system_profiler is the direct OS name source. A stored-only device
        // carries its address as a placeholder, which must not replace a real
        // name in the shared record.
        local
            .name
            .clone()
            .filter(|name| useful_device_name(name, &local.mac_address))
            .or_else(|| shared.name.clone())
    }

    fn import_missing_reason(&self, device: &BluetoothDevice) -> Option<String> {
        if device.classic.is_none() && device.le.is_none() {
            return Some("the shared record has no pairing keys".into());
        }
        if device.classic.is_some() {
            // The Classic half can be created from the shared link key. A
            // dual-mode record is imported as Classic only: set_device skips
            // the LE part with a warning, so an LE validation failure (e.g. an
            // unverified IRK order) must not block the usable Classic bond.
            return None;
        }
        if let Some(le) = &device.le {
            if le.irk.is_some() && le.irk_encoding.as_deref() != Some("windows") {
                return Some(
                    "unsupported IRK format (legacy byte order); export from an updated source OS first"
                        .into(),
                );
            }
            if le.ltk.is_none() && le.peripheral_ltk.is_none() && le.irk.is_none() {
                return Some("the shared LE record has no LTK or IRK".into());
            }
        }
        if device.le.is_some() {
            // An LE bond needs a row in the private paired.db, which BlueVein
            // does not write yet. Classic-only records are handled above.
            return Some(LE_CREATION_UNSUPPORTED.into());
        }
        None
    }

    fn update_reason(
        &self,
        current: &BluetoothDevice,
        desired: &BluetoothDevice,
    ) -> Option<String> {
        if desired.classic.is_none() && desired.le.is_some() && current.le.is_none() {
            // There is no Classic half to import and LE creation is unsupported.
            return Some(LE_CREATION_UNSUPPORTED.into());
        }
        if let Some(le) = &desired.le {
            if current.le.is_none() {
                // Dual-mode update: set_device writes the Classic part and
                // skips (with a warning) the LE part that cannot exist yet.
                return None;
            }
            if le.ltk.is_none() && self.needs_update(current, desired) {
                return Some(
                    "shared LE record has no device LTK; refusing to replace the macOS bond"
                        .into(),
                );
            }
            if le.irk.is_some() && le.irk_encoding.as_deref() != Some("windows") {
                return Some(
                    "unverified legacy IRK encoding; export from the updated source OS first"
                        .into(),
                );
            }
            if (le.ltk.is_some() || le.irk.is_some()) && le.address_type.is_none() {
                return Some(
                    "LE address type is missing; cannot address the existing macOS storage item"
                        .into(),
                );
            }
        }
        None
    }

    fn apply_pending(&mut self) -> Result<(), Box<dyn Error>> {
        if self.pending_reboot {
            self.pending_reboot = false;
            // The first write of the next batch must stop bluetoothd again.
            self.legacy_stopped = false;
            let message = "Pairing keys were written to the legacy bluetoothd preferences while bluetoothd was stopped. Restart the Mac before turning Bluetooth on; otherwise bluetoothd/cfprefsd can overwrite the new keys";
            log!("[BlueVein] {}", message);
            self.probe.announce_reboot_required(message);
        }
        if self.pending_restart {
            self.pending_restart = false;
            // A failed restart is not fatal: the next reboot applies the keys.
            if !matches!(self.probe.restart_bluetooth(), RestartOutcome::Restarted) {
                log!(
                    "[BlueVein] Bluetooth could not be restarted; the changed keys will be applied after the next reboot"
                );
            }
        }
        Ok(())
    }

    fn needs_update(&self, current: &BluetoothDevice, desired: &BluetoothDevice) -> bool {
        // `projection` ignores metadata the stores do not keep (names, deletion
        // markers, IRK encoding tag, key case), normalizes address types and
        // treats the Secure Connections EDIV/RAND on-disk forms as equal (see
        // `store::projection_for`). IRKs are already in the shared "windows"
        // order on both sides: the store reverses its on-disk value when
        // reading. Comparing projections therefore never reverses a key twice
        // and never mutates the input.
        if !desired.has_keys() {
            // An empty shared record is not a request to strip local keys.
            return false;
        }
        if current.le.is_none() {
            // Temporary limitation until LE import (paired.db) lands: a shared
            // LE record cannot be created on macOS yet, so an LE-only
            // difference must not trigger a rewrite every sync cycle when the
            // local device has no LE element (otherwise set_device would be
            // called on every 30 s pass). Classic differences are still
            // compared and applied; set_device skips the LE half with a
            // warning.
            let mut local = current.clone();
            local.le = None;
            let mut shared = desired.clone();
            shared.le = None;
            return self.store.projection(&local) != self.store.projection(&shared);
        }
        self.store.projection(current) != self.store.projection(desired)
    }

    fn prepare_local_export(
        &self,
        local: &BluetoothDevice,
        shared: &BluetoothDevice,
    ) -> BluetoothDevice {
        // The same rules as Windows: an unchanged key keeps the shared
        // type/PIN metadata, and a Secure Connections LE key is exported in
        // both roles when the shared record expects a peripheral key.
        let mut result = local.clone();
        if let (Some(local_classic), Some(shared_classic)) = (&mut result.classic, &shared.classic)
        {
            if local_classic.link_key.eq_ignore_ascii_case(&shared_classic.link_key) {
                local_classic.key_type = shared_classic.key_type;
                local_classic.pin_length = shared_classic.pin_length;
            }
        }
        if let (Some(local_le), Some(shared_le)) = (&mut result.le, &shared.le) {
            if let Some(ltk) = local_le.ltk.as_ref() {
                if matches!(ltk.authenticated, Some(2) | Some(3))
                    && shared_le.peripheral_ltk.is_some()
                {
                    local_le.peripheral_ltk = Some(ltk.clone());
                }
            }
        }
        result
    }

    fn migrate_shared_config(
        &self,
        config: &mut crate::config::BlueVeinConfig,
    ) -> Result<(), Box<dyn Error>> {
        // Tag only an untagged shared IRK whose bytes already match the local
        // canonical key; never guess the byte order of a different key.
        for adapter in self.get_adapters()? {
            for local in self.get_devices(&adapter)? {
                let Some(shared) = config
                    .adapters
                    .get_mut(&adapter)
                    .and_then(|adapter| adapter.devices.get_mut(&local.mac_address))
                else {
                    continue;
                };
                if let (Some(local_le), Some(shared_le)) = (&local.le, &mut shared.le) {
                    if shared_le.irk_encoding.is_none()
                        && shared_le.irk.is_some()
                        && local_le
                            .irk
                            .as_ref()
                            .zip(shared_le.irk.as_ref())
                            .is_some_and(|(local, shared)| local.eq_ignore_ascii_case(shared))
                    {
                        shared_le.irk_encoding = Some("windows".into());
                    }
                    if shared_le.address_type.as_deref() == Some("static") {
                        shared_le.address_type = Some("random".into());
                    }
                }
            }
        }
        Ok(())
    }

    fn get_adapters(&self) -> Result<Vec<String>, Box<dyn Error>> {
        let adapters = self.report()?;
        let mut addresses = Vec::new();
        let mut unresolved = 0usize;
        for adapter in &adapters {
            match adapter
                .address
                .as_deref()
                .map(normalize_mac)
                .filter(|address| valid_mac(address))
            {
                Some(address) => {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                None => unresolved += 1,
            }
        }
        if unresolved > 0 {
            // An adapter that cannot be addressed is not "no adapters": fail
            // the whole snapshot instead of reporting an empty one.
            let mut message = format!(
                "system_profiler did not report controller_address for {} Bluetooth controller(s) and no classic LocalAddress fallback was available in the System keychain; cannot address the adapter reliably",
                unresolved
            );
            if self.power_state() == PowerState::Off {
                message.push_str(". Bluetooth is turned off on this Mac");
            }
            return Err(message.into());
        }
        if addresses.is_empty() {
            return Err("macOS reported no Bluetooth adapter with a usable address".into());
        }
        Ok(addresses)
    }

    fn get_devices(&self, adapter_mac: &str) -> Result<Vec<BluetoothDevice>, Box<dyn Error>> {
        let Some(adapter) = self.adapter(adapter_mac)? else {
            return Err(self.missing_adapter_error(adapter_mac));
        };
        // A report that contains devices while the controller describes itself
        // as off is contradictory; it cannot be trusted for synchronization
        // decisions (a stale cache would hide that Bluetooth is off).
        let power = adapter
            .state
            .as_deref()
            .map(|state| power_state_from(Some(state)))
            .unwrap_or_else(|| self.power_state());
        if power == PowerState::Off {
            return Err(bluetooth_off_error());
        }
        let mut devices = Vec::new();
        let mut seen = HashSet::new();
        for info in &adapter.devices {
            let Some(address) = info
                .address
                .as_deref()
                .map(normalize_mac)
                .filter(|address| valid_mac(address))
            else {
                // Some accessories/older macOS versions omit device_address.
                // Such an entry cannot be matched to stored keys; skipping it
                // is not a partial key read (it was never addressable).
                log!(
                    "[BlueVein] system_profiler reported a device without a usable address on adapter {}; it cannot be matched to stored keys",
                    normalize_mac(adapter_mac)
                );
                continue;
            };
            if !seen.insert(address.clone()) {
                continue;
            }
            match self.store.read_device_for_adapter(&address, adapter_mac) {
                Ok(Some(mut device)) => {
                    if !device.has_keys() {
                        log!(
                            "[BlueVein] Stored record for {} has no pairing keys; skipping",
                            address
                        );
                        continue;
                    }
                    device.mac_address = address;
                    let report_name = info
                        .name
                        .as_deref()
                        .filter(|name| useful_device_name(name, &device.mac_address))
                        .map(str::to_string);
                    device.name = report_name.or(device.name);
                    devices.push(device);
                }
                Ok(None) => {
                    // No key material is the normal state of a device that was
                    // never paired here; it is not an unreadable element.
                    log!(
                        "[BlueVein] No stored pairing keys for {} on this Mac; skipping",
                        address
                    );
                }
                Err(error) => {
                    // One unreadable device must fail the whole snapshot: the
                    // monitor would otherwise publish a deletion marker for a
                    // live bond.
                    return Err(format!(
                        "Cannot read the stored pairing keys of {} on adapter {}: {}",
                        address, adapter_mac, error
                    )
                    .into());
                }
            }
        }
        // Pairing keys are the authoritative bond state. A device that is
        // switched off or out of range is missing from system_profiler but is
        // still paired; report it from the store instead of treating it as
        // unpaired. An unreadable item fails the whole snapshot above.
        let stored = self.store.list_devices(adapter_mac).map_err(|error| {
            format!(
                "Cannot list the stored pairing keys on adapter {}: {}",
                adapter_mac, error
            )
        })?;
        for mut device in stored {
            let address = normalize_mac(&device.mac_address);
            if !valid_mac(&address) {
                continue;
            }
            if !device.has_keys() || !seen.insert(address.clone()) {
                continue;
            }
            device.mac_address = address.clone();
            // system_profiler has no name for this device; the address is the
            // only stable identifier.
            device.name = Some(address);
            devices.push(device);
        }
        if devices.is_empty() {
            // An empty snapshot is indistinguishable from "Bluetooth was
            // switched off" without the controller state. Never turn that into
            // a silent empty snapshot when the state is unknown.
            return match power {
                PowerState::On => {
                    log!(
                        "[BlueVein] system_profiler reports no paired devices for adapter {}",
                        normalize_mac(adapter_mac)
                    );
                    Ok(Vec::new())
                }
                PowerState::Off => Err(bluetooth_off_error()),
                PowerState::Unknown => Err(format!(
                    "macOS reports no paired devices for adapter {} and the controller power state is unavailable; refusing to report an empty snapshot because Bluetooth may be off",
                    normalize_mac(adapter_mac)
                )
                .into()),
            };
        }
        Ok(devices)
    }

    fn get_device(
        &self,
        adapter_mac: &str,
        device_mac: &str,
    ) -> Result<BluetoothDevice, Box<dyn Error>> {
        let Some(adapter) = self.adapter(adapter_mac)? else {
            return Err(self.missing_adapter_error(adapter_mac));
        };
        let address = normalize_mac(device_mac);
        let report_name = adapter
            .devices
            .iter()
            .find(|info| {
                info.address
                    .as_deref()
                    .map(normalize_mac)
                    .is_some_and(|info_address| info_address == address)
            })
            .and_then(|info| info.name.as_deref())
            .filter(|name| useful_device_name(name, &address))
            .map(str::to_string);
        match self.store.read_device_for_adapter(&address, adapter_mac) {
            Ok(Some(mut device)) => {
                if !device.has_keys() {
                    return Err(format!(
                        "Device {} has a stored record without pairing keys on this Mac; pair it again in macOS",
                        address
                    )
                    .into());
                }
                device.mac_address = address;
                device.name = report_name.or(device.name);
                Ok(device)
            }
            Ok(None) => Err(format!(
                "Device {} has no stored pairing keys on this Mac",
                address
            )
            .into()),
            Err(error) => Err(format!(
                "Cannot read the stored pairing keys of {}: {}",
                address, error
            )
            .into()),
        }
    }

    fn set_device(
        &mut self,
        adapter_mac: &str,
        device: &BluetoothDevice,
    ) -> Result<(), Box<dyn Error>> {
        let adapter = normalize_mac(adapter_mac);
        if !self
            .get_adapters()?
            .iter()
            .any(|present| present == &adapter)
        {
            return Err(format!(
                "Bluetooth adapter {} is not present in the current system_profiler report",
                adapter_mac
            )
            .into());
        }
        // `LocalAddress` of a new classic item is the adapter address, so an
        // adapter without a usable address cannot accept an import.
        if self.adapter(&adapter)?.is_none() {
            return Err(format!(
                "Bluetooth adapter {} is not present in the current system_profiler report",
                adapter_mac
            )
            .into());
        }
        let address = normalize_mac(&device.mac_address);
        if device.classic.is_none() && device.le.is_none() {
            return Err(format!("Device {} has no Classic or LE keys to write", address).into());
        }
        let existing = match self.store.read_device_for_adapter(&address, &adapter) {
            Ok(existing) => existing,
            Err(error) => {
                return Err(format!(
                    "Cannot read the stored pairing keys of {}: {}",
                    address, error
                )
                .into());
            }
        };
        let mut keys_to_write = device.clone();
        let mut skipped_le = false;
        if let Some(le) = &device.le {
            let has_le_key = le.ltk.is_some()
                || le.peripheral_ltk.is_some()
                || le.irk.is_some()
                || le.csrk_local.is_some()
                || le.csrk_remote.is_some();
            let existing_le = existing.as_ref().and_then(|existing| existing.le.as_ref());
            if !has_le_key || existing_le.is_none() {
                if device.classic.is_none() {
                    if !has_le_key {
                        return Err(format!("Device {} has no LE keys to write", address).into());
                    }
                    // Writing the keychain item alone does not make bluetoothd
                    // list the device: LE pairing needs the private paired.db
                    // row too.
                    return Err(
                        format!("Device {}: {}.", address, LE_CREATION_UNSUPPORTED).into()
                    );
                }
                // Dual-mode record: the Classic item alone creates a usable
                // bond. The LE half either has no keys or needs paired.db, so
                // it is dropped from the write instead of failing the whole
                // device; no orphan LE item is created. needs_update ignores
                // LE differences while the local LE element is absent, so this
                // warning is not repeated every sync cycle.
                skipped_le = true;
                keys_to_write.le = None;
            }
        }
        if let Some(le) = &keys_to_write.le {
            if le.irk.is_some() && le.irk_encoding.as_deref() != Some("windows") {
                return Err(format!(
                    "Device {} has an IRK with an unsupported byte order; export from an updated source OS first",
                    address
                )
                .into());
            }
            // Reaching this point means `existing.le` is present: a missing
            // local LE element was either refused (LE-only) or dropped above.
            let existing_ltk = existing
                .as_ref()
                .and_then(|existing| existing.le.as_ref())
                .is_some_and(|existing| {
                    existing.ltk.is_some() || existing.peripheral_ltk.is_some()
                });
            if le.ltk.is_none() && le.peripheral_ltk.is_none() && existing_ltk {
                return Err(format!(
                    "Refusing to replace the existing LE bond of {} with an IRK-only record",
                    address
                )
                .into());
            }
            if (le.ltk.is_some() || le.irk.is_some()) && le.address_type.is_none() {
                return Err(format!(
                    "Device {} has no LE address type; cannot address the existing macOS storage item",
                    address
                )
                .into());
            }
        }
        // A missing Classic record is created from the shared key; this is the
        // normal import path for a bond made on Linux/Windows. bluetoothd
        // rebuilds its device list from MobileBluetooth items on restart, so
        // apply_pending's restart makes the device appear as paired.
        //
        // The store performs the byte-order conversions (IRK reversal, legacy
        // plist link-key reversal), the SC Local/Remote mirroring and the merge
        // with unknown keychain fields. Passing the canonical record unchanged
        // is what prevents a second conversion here.
        self.prepare_local_write()?;
        self.store
            .write_device(&adapter, &keys_to_write)
            .map_err(|error| format!("Cannot write the pairing keys of {}: {}", address, error))?;
        self.finish_local_write();
        if skipped_le {
            log!("[BlueVein] {}", le_import_warning(&address));
        }
        Ok(())
    }

    fn remove_device(
        &mut self,
        adapter_mac: &str,
        device_mac: &str,
    ) -> Result<(), Box<dyn Error>> {
        // Only the stored keys are removed. A full unpair (paired.db,
        // bluetoothd's device list) is not performed; restart_bluetoothd or a
        // reboot makes bluetoothd drop the bond without keys.
        let adapter = normalize_mac(adapter_mac);
        if !self
            .get_adapters()?
            .iter()
            .any(|present| present == &adapter)
        {
            return Err(format!(
                "Bluetooth adapter {} is not present in the current system_profiler report",
                adapter_mac
            )
            .into());
        }
        let address = normalize_mac(device_mac);
        self.prepare_local_write()?;
        self.store.delete_device(&adapter, &address).map_err(|error| {
            format!("Cannot delete the stored keys of {}: {}", address, error)
        })?;
        match self.store.read_device(&address) {
            Ok(Some(_)) => {
                return Err(format!(
                    "Stored keys for {} still exist after removal",
                    address
                )
                .into());
            }
            Ok(None) => {}
            Err(error) => {
                return Err(format!("Cannot verify the removal of {}: {}", address, error).into());
            }
        }
        self.finish_local_write();
        Ok(())
    }
}

/// Best-effort fallback used when `system_profiler` omits the controller
/// address. Real `security` invocations happen only in production; tests use
/// the fake probe.
struct SystemCommands;

impl SystemCommands {
    fn security_output(
        &self,
        arguments: &[&str],
    ) -> Result<std::process::Output, Box<dyn Error>> {
        Command::new(SECURITY)
            .args(arguments)
            .output()
            .map_err(|error| format!("Cannot run {SECURITY}: {error}").into())
    }

    fn classic_local_address(&self, account: &str) -> Result<Option<String>, Box<dyn Error>> {
        // Attributes are not encrypted; reading the secret may still hit the
        // item ACL, in which case the fallback simply has one less candidate.
        let output = self.security_output(&[
            "find-generic-password",
            "-a",
            account,
            "-s",
            CLASSIC_SERVICE,
            "-w",
            SYSTEM_KEYCHAIN,
        ])?;
        if !output.status.success() || output.stdout.is_empty() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "security find-generic-password returned {}",
                if detail.trim().is_empty() {
                    "no data"
                } else {
                    detail.trim()
                }
            )
            .into());
        }
        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| "security output is not UTF-8 text")?;
        let secret = decode_secret_output(text)?;
        local_address_from_classic_secret(&secret)
    }
}

impl MacosProbe for SystemCommands {
    fn bluetooth_report(&self) -> Result<Vec<Controller>, Box<dyn Error>> {
        Ok(system::bluetooth_report()?
            .into_iter()
            .map(Controller::from)
            .collect())
    }

    fn controller_state(&self) -> Result<Option<String>, Box<dyn Error>> {
        let output = system::run_with_timeout(
            SYSTEM_PROFILER,
            &["-xml", "-detailLevel", "full", "SPBluetoothDataType"],
            system::COMMAND_TIMEOUT,
        )?;
        if !output.status.success() {
            return Err(format!(
                "system_profiler failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        parse_controller_state(&output.stdout)
    }

    fn classic_adapter_addresses(&self) -> Result<Vec<String>, Box<dyn Error>> {
        let output = self.security_output(&["dump-keychain", SYSTEM_KEYCHAIN])?;
        if !output.status.success() {
            return Err(format!(
                "security dump-keychain failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
            .into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let accounts = parse_dump_keychain_accounts(&text, CLASSIC_SERVICE);
        let mut addresses = Vec::new();
        for account in accounts {
            // A classic account is the device MAC. Rejecting anything else
            // keeps a crafted keychain entry from being passed to `security`
            // as an option-like argument.
            if !valid_mac(&account) {
                log!(
                    "[BlueVein] Ignoring a classic keychain account that is not a MAC address: {}",
                    account
                );
                continue;
            }
            match self.classic_local_address(&account) {
                Ok(Some(address)) => {
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                Ok(None) => log!(
                    "[BlueVein] Classic keychain item for {} has no LocalAddress",
                    account
                ),
                Err(error) => log!(
                    "[BlueVein] Cannot read LocalAddress from the classic keychain item for {}: {}",
                    account,
                    error
                ),
            }
        }
        Ok(addresses)
    }

    fn restart_bluetooth(&self) -> RestartOutcome {
        system::restart_bluetoothd()
    }

    fn sip_status(&self) -> SipStatus {
        system::sip_status()
    }

    fn stop_bluetoothd(&self) -> Result<(), Box<dyn Error>> {
        system::stop_bluetoothd()
    }

    fn bluetoothd_is_running(&self) -> Result<bool, Box<dyn Error>> {
        system::bluetoothd_running()
    }
}

fn bluetooth_off_error() -> Box<dyn Error> {
    "Bluetooth is turned off on this Mac; turn Bluetooth on before BlueVein reads or imports pairing keys"
        .into()
}

fn valid_mac(address: &str) -> bool {
    is_valid_mac_hex(&normalize_mac(address).replace(':', ""))
}

fn power_state_from(state: Option<&str>) -> PowerState {
    let Some(state) = state else {
        return PowerState::Unknown;
    };
    let state = state.trim().to_ascii_lowercase();
    // `system_profiler` reports `attrib_on`/`attrib_off`; accept the textual
    // "Bluetooth Power: on/off" form used by older reports as well.
    let off = state == "attrib_off"
        || state == "off"
        || state.ends_with("_off")
        || state.ends_with(" off")
        || state.contains("power: off");
    let on = state == "attrib_on"
        || state == "on"
        || state.ends_with("_on")
        || state.ends_with(" on")
        || state.contains("power: on");
    if off {
        PowerState::Off
    } else if on {
        PowerState::On
    } else {
        PowerState::Unknown
    }
}

/// `controller_properties.controller_state` from `system_profiler -xml`.
fn parse_controller_state(data: &[u8]) -> Result<Option<String>, Box<dyn Error>> {
    let value = plist::Value::from_reader(Cursor::new(data))
        .map_err(|error| format!("Cannot parse the system_profiler plist: {error}"))?;
    Ok(find_controller_state(&value))
}

fn find_controller_state(value: &plist::Value) -> Option<String> {
    if let Some(dictionary) = value.as_dictionary() {
        if let Some(properties) = dictionary
            .get("controller_properties")
            .and_then(plist::Value::as_dictionary)
        {
            if let Some(state) = properties
                .get("controller_state")
                .and_then(plist::Value::as_string)
            {
                return Some(state.to_string());
            }
        }
        for nested in dictionary.values() {
            if let Some(state) = find_controller_state(nested) {
                return Some(state);
            }
        }
    } else if let Some(array) = value.as_array() {
        for nested in array {
            if let Some(state) = find_controller_state(nested) {
                return Some(state);
            }
        }
    }
    None
}

/// `security dump-keychain` lists one `genp` block per item. The parser lives
/// with the keychain backend; `SystemCommands` uses it for the `LocalAddress`
/// fallback.
fn local_address_from_classic_secret(bytes: &[u8]) -> Result<Option<String>, Box<dyn Error>> {
    let value = parse_secret_bytes(bytes)?;
    let dictionary = value
        .as_dictionary()
        .ok_or("Classic keychain secret is not a dictionary")?;
    let Some(address) = dictionary.get("LocalAddress").and_then(plist::Value::as_string) else {
        return Ok(None);
    };
    let normalized = normalize_mac(address);
    if !valid_mac(&normalized) {
        return Err(format!(
            "Classic keychain secret has an invalid LocalAddress: {address}"
        )
        .into());
    }
    Ok(Some(normalized))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::{ClassicKeys, CsrkKey, LeKeys, LeLongTermKey};
    use crate::macos::system::DeviceInfo;
    use std::collections::HashMap;
    use std::sync::Arc;

    const ADAPTER: &str = "34:2E:B6:91:8B:26";
    const DEVICE: &str = "D1:02:38:A1:49:B0";

    fn device_info(name: Option<&str>, address: Option<&str>) -> DeviceInfo {
        DeviceInfo {
            name: name.map(str::to_string),
            address: address.map(str::to_string),
        }
    }

    fn adapter(address: Option<&str>, devices: Vec<DeviceInfo>) -> Controller {
        Controller {
            address: address.map(str::to_string),
            state: None,
            devices,
        }
    }

    fn adapter_with_state(
        address: Option<&str>,
        state: Option<&str>,
        devices: Vec<DeviceInfo>,
    ) -> Controller {
        Controller {
            address: address.map(str::to_string),
            state: state.map(str::to_string),
            devices,
        }
    }

    fn classic_bond(address: &str) -> BluetoothDevice {
        BluetoothDevice {
            mac_address: address.into(),
            name: None,
            pending_deletion: None,
            classic: Some(ClassicKeys {
                link_key: "11".repeat(16),
                key_type: 5,
                pin_length: 0,
            }),
            le: None,
        }
    }

    fn le_bond(address: &str) -> BluetoothDevice {
        BluetoothDevice {
            mac_address: address.into(),
            name: None,
            pending_deletion: None,
            classic: None,
            le: Some(LeKeys {
                ltk: Some(LeLongTermKey {
                    key: "AA".repeat(16),
                    authenticated: Some(3),
                    enc_size: Some(16),
                    ediv: None,
                    rand: None,
                }),
                peripheral_ltk: Some(LeLongTermKey {
                    key: "BB".repeat(16),
                    authenticated: Some(3),
                    enc_size: Some(16),
                    ediv: None,
                    rand: None,
                }),
                irk: Some("00112233445566778899AABBCCDDEEFF".into()),
                irk_encoding: Some("windows".into()),
                address_type: Some("random".into()),
                ..Default::default()
            }),
        }
    }

    fn dual_bond(address: &str) -> BluetoothDevice {
        let mut device = le_bond(address);
        device.classic = Some(ClassicKeys {
            link_key: "22".repeat(16),
            key_type: 5,
            pin_length: 4,
        });
        device
    }

    #[derive(Default)]
    struct StoreState {
        devices: HashMap<String, BluetoothDevice>,
        failing: HashSet<String>,
        writes: Vec<(String, BluetoothDevice)>,
        deletes: Vec<(String, String)>,
        keep_on_delete: bool,
        kind: Option<StorageKind>,
        events: Option<Arc<Mutex<Vec<String>>>>,
    }

    #[derive(Clone, Default)]
    struct FakeStore {
        state: Arc<Mutex<StoreState>>,
    }

    impl FakeStore {
        fn seed(&self, device: BluetoothDevice) {
            self.state
                .lock()
                .unwrap()
                .devices
                .insert(normalize_mac(&device.mac_address), device);
        }

        fn fail_reads(&self, address: &str) {
            self.state
                .lock()
                .unwrap()
                .failing
                .insert(normalize_mac(address));
        }

        fn writes(&self) -> Vec<(String, BluetoothDevice)> {
            self.state.lock().unwrap().writes.clone()
        }

        fn deletes(&self) -> Vec<(String, String)> {
            self.state.lock().unwrap().deletes.clone()
        }

        fn keep_keys_on_delete(&self) {
            self.state.lock().unwrap().keep_on_delete = true;
        }

        fn with_storage_kind(&self, kind: StorageKind) {
            self.state.lock().unwrap().kind = Some(kind);
        }

        fn record_events(&self, events: Arc<Mutex<Vec<String>>>) {
            self.state.lock().unwrap().events = Some(events);
        }
    }

    impl KeyStore for FakeStore {
        fn storage_name(&self) -> &'static str {
            "fake key store"
        }

        fn storage_kind(&self) -> StorageKind {
            self.state
                .lock()
                .unwrap()
                .kind
                .unwrap_or(StorageKind::Keychain)
        }

        fn projection(&self, device: &BluetoothDevice) -> BluetoothDevice {
            store::projection_for(self.storage_kind(), device)
        }

        fn read_device(
            &self,
            address: &str,
        ) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
            let state = self.state.lock().unwrap();
            let address = normalize_mac(address);
            if state.failing.contains(&address) {
                return Err(format!("simulated key store failure for {address}").into());
            }
            Ok(state.devices.get(&address).cloned())
        }

        fn list_devices(
            &self,
            _adapter_mac: &str,
        ) -> Result<Vec<BluetoothDevice>, Box<dyn Error>> {
            let state = self.state.lock().unwrap();
            if let Some(address) = state.failing.iter().next() {
                return Err(format!("simulated key store failure for {address}").into());
            }
            Ok(state.devices.values().cloned().collect())
        }

        fn write_device(
            &mut self,
            adapter_mac: &str,
            device: &BluetoothDevice,
        ) -> Result<(), Box<dyn Error>> {
            let mut state = self.state.lock().unwrap();
            if let Some(events) = &state.events {
                events.lock().unwrap().push("write".into());
            }
            state
                .writes
                .push((normalize_mac(adapter_mac), device.clone()));
            state
                .devices
                .insert(normalize_mac(&device.mac_address), device.clone());
            Ok(())
        }

        fn delete_device(
            &mut self,
            adapter_mac: &str,
            device_mac: &str,
        ) -> Result<(), Box<dyn Error>> {
            let mut state = self.state.lock().unwrap();
            if let Some(events) = &state.events {
                events.lock().unwrap().push("delete".into());
            }
            let address = normalize_mac(device_mac);
            state
                .deletes
                .push((normalize_mac(adapter_mac), address.clone()));
            if !state.keep_on_delete {
                state.devices.remove(&address);
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct ProbeState {
        report: Vec<Controller>,
        report_error: Option<String>,
        state: Option<String>,
        state_error: Option<String>,
        local_addresses: Vec<String>,
        local_addresses_error: Option<String>,
        restarts: usize,
        restart_outcome: Option<RestartOutcome>,
        sip: Option<SipStatus>,
        stop_error: Option<String>,
        bluetoothd_running: bool,
        events: Option<Arc<Mutex<Vec<String>>>>,
    }

    #[derive(Clone, Default)]
    struct FakeProbe {
        state: Arc<Mutex<ProbeState>>,
    }

    impl FakeProbe {
        fn with_report(adapters: Vec<Controller>) -> Self {
            let probe = Self::default();
            probe.state.lock().unwrap().report = adapters;
            probe
        }

        fn failing_report(message: &str) -> Self {
            let probe = Self::default();
            probe.state.lock().unwrap().report_error = Some(message.into());
            probe
        }

        fn with_state(self, state: &str) -> Self {
            self.state.lock().unwrap().state = Some(state.into());
            self
        }

        fn with_local_addresses(self, addresses: &[&str]) -> Self {
            self.state.lock().unwrap().local_addresses =
                addresses.iter().map(|address| (*address).to_string()).collect();
            self
        }

        fn with_restart_outcome(self, outcome: RestartOutcome) -> Self {
            self.state.lock().unwrap().restart_outcome = Some(outcome);
            self
        }

        fn with_sip(self, sip: SipStatus) -> Self {
            self.state.lock().unwrap().sip = Some(sip);
            self
        }

        fn set_bluetoothd_running(&self, running: bool) {
            self.state.lock().unwrap().bluetoothd_running = running;
        }

        fn fail_stop(self, message: &str) -> Self {
            self.state.lock().unwrap().stop_error = Some(message.into());
            self
        }

        fn record_events(&self, events: Arc<Mutex<Vec<String>>>) {
            self.state.lock().unwrap().events = Some(events);
        }

        fn restarts(&self) -> usize {
            self.state.lock().unwrap().restarts
        }
    }

    fn record_event(state: &ProbeState, event: &str) {
        if let Some(events) = &state.events {
            events.lock().unwrap().push(event.into());
        }
    }

    impl MacosProbe for FakeProbe {
        fn bluetooth_report(&self) -> Result<Vec<Controller>, Box<dyn Error>> {
            let state = self.state.lock().unwrap();
            match &state.report_error {
                Some(message) => Err(message.clone().into()),
                None => Ok(state.report.clone()),
            }
        }

        fn controller_state(&self) -> Result<Option<String>, Box<dyn Error>> {
            let state = self.state.lock().unwrap();
            match &state.state_error {
                Some(message) => Err(message.clone().into()),
                None => Ok(state.state.clone()),
            }
        }

        fn classic_adapter_addresses(&self) -> Result<Vec<String>, Box<dyn Error>> {
            let state = self.state.lock().unwrap();
            match &state.local_addresses_error {
                Some(message) => Err(message.clone().into()),
                None => Ok(state.local_addresses.clone()),
            }
        }

        fn restart_bluetooth(&self) -> RestartOutcome {
            let mut state = self.state.lock().unwrap();
            state.restarts += 1;
            state.restart_outcome.unwrap_or(RestartOutcome::Restarted)
        }

        fn sip_status(&self) -> SipStatus {
            self.state
                .lock()
                .unwrap()
                .sip
                .unwrap_or(SipStatus::Disabled)
        }

        fn stop_bluetoothd(&self) -> Result<(), Box<dyn Error>> {
            let mut state = self.state.lock().unwrap();
            record_event(&state, "stop");
            if let Some(message) = &state.stop_error {
                return Err(message.clone().into());
            }
            state.bluetoothd_running = false;
            Ok(())
        }

        fn bluetoothd_is_running(&self) -> Result<bool, Box<dyn Error>> {
            Ok(self.state.lock().unwrap().bluetoothd_running)
        }

        fn announce_reboot_required(&self, _message: &str) {
            let state = self.state.lock().unwrap();
            record_event(&state, "reboot");
        }
    }

    fn manager(store: &FakeStore, probe: &FakeProbe) -> MacosBluetoothManager {
        MacosBluetoothManager::for_test(Box::new(store.clone()), Box::new(probe.clone()))
    }

    #[test]
    fn adapters_are_normalized_and_deduplicated() {
        let probe = FakeProbe::with_report(vec![
            adapter(Some("aa:bb:cc:dd:ee:ff"), Vec::new()),
            adapter(Some("AA-BB-CC-DD-EE-FF"), Vec::new()),
        ]);
        let store = FakeStore::default();
        assert_eq!(
            manager(&store, &probe).get_adapters().unwrap(),
            vec!["AA:BB:CC:DD:EE:FF".to_string()]
        );
    }

    #[test]
    fn adapter_address_falls_back_to_classic_local_address() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            None,
            vec![device_info(Some("Keyboard"), Some("d1:02:38:a1:49:b0"))],
        )])
        .with_local_addresses(&["f0:18:98:3e:e7:a8"]);
        let manager = manager(&store, &probe);
        assert_eq!(
            manager.get_adapters().unwrap(),
            vec!["F0:18:98:3E:E7:A8".to_string()]
        );
        let devices = manager.get_devices("F0:18:98:3E:E7:A8").unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].mac_address, DEVICE);
        assert_eq!(devices[0].name.as_deref(), Some("Keyboard"));
    }

    #[test]
    fn adapter_without_any_address_is_an_error_not_an_empty_list() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(None, Vec::new())]);
        let error = manager(&store, &probe).get_adapters().unwrap_err().to_string();
        assert!(error.contains("controller_address"), "{error}");
        assert!(error.contains("LocalAddress"), "{error}");
    }

    #[test]
    fn system_profiler_failure_uses_the_classic_local_address_fallback() {
        let store = FakeStore::default();
        let probe = FakeProbe::failing_report("system_profiler failed: simulated")
            .with_local_addresses(&["34:2e:b6:91:8b:26"]);
        assert_eq!(
            manager(&store, &probe).get_adapters().unwrap(),
            vec![ADAPTER.to_string()]
        );
    }

    #[test]
    fn system_profiler_failure_without_fallback_is_an_error() {
        let store = FakeStore::default();
        let probe = FakeProbe::failing_report("system_profiler failed: simulated");
        let error = manager(&store, &probe).get_adapters().unwrap_err().to_string();
        assert!(error.contains("system_profiler failed: simulated"), "{error}");
    }

    #[test]
    fn get_devices_fails_when_one_device_cannot_be_read() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        store.fail_reads("AA:BB:CC:DD:EE:FF");
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![
                device_info(None, Some(DEVICE)),
                device_info(None, Some("AA:BB:CC:DD:EE:FF")),
            ],
        )]);
        let error = manager(&store, &probe).get_devices(ADAPTER).unwrap_err().to_string();
        assert!(error.contains("AA:BB:CC:DD:EE:FF"), "{error}");
        assert!(error.contains("simulated key store failure"), "{error}");
    }

    #[test]
    fn get_devices_skips_unpaired_devices_and_keeps_both_ltk_roles() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![
                device_info(None, Some(DEVICE)),
                device_info(Some("Unknown"), Some("AA:BB:CC:DD:EE:FF")),
                device_info(None, Some("D1-02-38-A1-49-B0")),
            ],
        )]);
        let devices = manager(&store, &probe).get_devices(ADAPTER).unwrap();
        assert_eq!(devices.len(), 1);
        let le = devices[0].le.as_ref().unwrap();
        assert_eq!(le.ltk.as_ref().unwrap().key, "AA".repeat(16));
        assert_eq!(le.peripheral_ltk.as_ref().unwrap().key, "BB".repeat(16));
        assert_eq!(le.irk.as_deref(), Some("00112233445566778899AABBCCDDEEFF"));
    }

    #[test]
    fn get_devices_merges_stored_devices_that_are_not_reported() {
        const STORED_ONLY: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        store.seed(classic_bond(STORED_ONLY));
        // The stored-only device is switched off: system_profiler lists only
        // the first device.
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(Some("MX Keys"), Some(DEVICE))],
        )])
        .with_state("attrib_on");
        let devices = manager(&store, &probe).get_devices(ADAPTER).unwrap();
        assert_eq!(devices.len(), 2, "duplicates or a missing device: {devices:?}");
        let reported = devices
            .iter()
            .find(|device| device.mac_address == DEVICE)
            .unwrap();
        assert_eq!(reported.name.as_deref(), Some("MX Keys"));
        assert!(reported.classic.is_none());
        assert!(reported.le.is_some());
        let stored = devices
            .iter()
            .find(|device| device.mac_address == STORED_ONLY)
            .unwrap();
        // No name is available outside system_profiler: the address is used.
        assert_eq!(stored.name.as_deref(), Some(STORED_ONLY));
        assert!(stored.classic.is_some());
        assert!(stored.le.is_none());
    }

    #[test]
    fn get_devices_reports_a_stored_only_le_device_with_its_address_type() {
        const STORED_ONLY: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        store.seed(le_bond(STORED_ONLY));
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_on");
        let devices = manager(&store, &probe).get_devices(ADAPTER).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].mac_address, STORED_ONLY);
        assert_eq!(devices[0].name.as_deref(), Some(STORED_ONLY));
        assert!(devices[0].classic.is_none());
        assert_eq!(
            devices[0]
                .le
                .as_ref()
                .and_then(|le| le.address_type.as_deref()),
            Some("random")
        );
    }

    #[test]
    fn get_devices_fails_when_a_stored_only_device_cannot_be_read() {
        const STORED_ONLY: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        store.fail_reads(STORED_ONLY);
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let error = manager(&store, &probe)
            .get_devices(ADAPTER)
            .unwrap_err()
            .to_string();
        // The unreadable element must fail the whole snapshot, not just omit
        // one device (the monitor would otherwise publish a deletion marker).
        assert!(error.contains(STORED_ONLY), "{error}");
        assert!(error.contains("simulated key store failure"), "{error}");
    }

    #[test]
    fn set_device_imports_a_classic_bond_absent_from_system_profiler() {
        const IMPORTED: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_on");
        let mut manager = manager(&store, &probe);
        manager
            .set_device(ADAPTER, &classic_bond(IMPORTED))
            .unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, ADAPTER);
        assert_eq!(writes[0].1.mac_address, IMPORTED);
        assert_eq!(
            writes[0].1.classic.as_ref().unwrap().link_key,
            "11".repeat(16)
        );
        // The written item must be visible in the next snapshot.
        let devices = manager.get_devices(ADAPTER).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].mac_address, IMPORTED);
        assert!(devices[0].classic.is_some());
    }

    #[test]
    fn set_device_requires_an_adapter_address_for_a_classic_import() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(None, Vec::new())]);
        let mut manager = manager(&store, &probe);
        let error = manager
            .set_device(ADAPTER, &classic_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(error.contains("controller_address"), "{error}");
        assert!(store.writes().is_empty());
    }

    #[test]
    fn classic_import_is_activated_by_apply_pending() {
        const IMPORTED: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_on");
        let mut manager = manager(&store, &probe);
        manager
            .set_device(ADAPTER, &classic_bond(IMPORTED))
            .unwrap();
        manager.apply_pending().unwrap();
        // The sync loop calls apply_pending after every import batch; for the
        // keychain store it restarts bluetoothd, which rebuilds the device list
        // from the MobileBluetooth item.
        assert_eq!(probe.restarts(), 1);
    }

    #[test]
    fn empty_device_list_with_bluetooth_off_is_an_error() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_off");
        let error = manager(&store, &probe).get_devices(ADAPTER).unwrap_err().to_string();
        assert!(error.contains("turned off"), "{error}");
    }

    #[test]
    fn empty_device_list_with_bluetooth_on_is_empty() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_on");
        assert!(manager(&store, &probe).get_devices(ADAPTER).unwrap().is_empty());
    }

    #[test]
    fn empty_device_list_with_unknown_power_state_is_refused() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())]);
        let error = manager(&store, &probe).get_devices(ADAPTER).unwrap_err().to_string();
        assert!(error.contains("empty snapshot"), "{error}");
    }

    #[test]
    fn missing_adapter_is_an_error() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some("11:22:33:44:55:66"), Vec::new())]);
        let error = manager(&store, &probe)
            .get_devices(ADAPTER)
            .unwrap_err()
            .to_string();
        assert!(error.contains(ADAPTER), "{error}");
        assert!(error.contains("not present"), "{error}");
    }

    #[test]
    fn get_device_missing_store_record_is_a_clear_error() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(Some("Keyboard"), Some(DEVICE))],
        )]);
        let error = manager(&store, &probe)
            .get_device(ADAPTER, DEVICE)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no stored pairing keys"), "{error}");
        assert!(error.contains(DEVICE), "{error}");
    }

    #[test]
    fn get_device_uses_the_system_profiler_name() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(Some("MX Keys"), Some(DEVICE))],
        )]);
        let device = manager(&store, &probe).get_device(ADAPTER, DEVICE).unwrap();
        assert_eq!(device.name.as_deref(), Some("MX Keys"));
    }

    #[test]
    fn set_device_imports_only_the_classic_half_of_a_dual_mode_bond() {
        const IMPORTED: &str = "AA:BB:CC:DD:EE:FF";
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())])
            .with_state("attrib_on");
        let mut manager = manager(&store, &probe);
        // The device is absent from system_profiler and the shared record has
        // both transports. The Classic item is written; LE creation is
        // unsupported, so it must be skipped instead of failing the import.
        manager
            .set_device(ADAPTER, &dual_bond(IMPORTED))
            .unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, ADAPTER);
        assert_eq!(writes[0].1.mac_address, IMPORTED);
        assert!(writes[0].1.classic.is_some());
        assert!(writes[0].1.le.is_none());
        // No second write attempted to create the LE item.
        let devices = manager.get_devices(ADAPTER).unwrap();
        assert_eq!(devices.len(), 1);
        assert!(devices[0].classic.is_some());
        assert!(devices[0].le.is_none());
    }

    #[test]
    fn dual_mode_import_warning_explains_the_skipped_le_part() {
        let warning = le_import_warning(DEVICE);
        assert!(
            warning.contains("LE pairing for D1:02:38:A1:49:B0 is not supported yet"),
            "{warning}"
        );
        assert!(warning.contains("imported classic key only"), "{warning}");
        assert!(warning.contains("requires paired.db integration"), "{warning}");
    }

    #[test]
    fn set_device_refuses_le_creation_for_a_missing_device() {
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())]);
        let mut manager = manager(&store, &probe);
        let error = manager
            .set_device(ADAPTER, &le_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("LE pairing creation is not supported yet (requires paired.db integration)"),
            "{error}"
        );
        assert!(error.contains(DEVICE), "{error}");
        assert!(store.writes().is_empty());
    }

    #[test]
    fn set_device_creates_a_classic_record_for_a_reported_device() {
        // The OS still reports the device but its keychain item is gone:
        // writing the link key back is recovery, not a new pairing.
        let store = FakeStore::default();
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        manager.set_device(ADAPTER, &classic_bond(DEVICE)).unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, ADAPTER);
        assert!(writes[0].1.classic.is_some());
        assert!(writes[0].1.le.is_none());
    }

    #[test]
    fn set_device_does_not_create_a_missing_le_transport() {
        let store = FakeStore::default();
        store.seed(classic_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        let error = manager
            .set_device(ADAPTER, &le_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("LE pairing creation is not supported yet"),
            "{error}"
        );
        assert!(store.writes().is_empty());
    }

    #[test]
    fn set_device_writes_canonical_keys_once() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        let desired = le_bond(DEVICE);
        manager.set_device(ADAPTER, &desired).unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, ADAPTER);
        // The canonical "windows" IRK must reach the store unchanged: the
        // store reverses it exactly once for the macOS on-disk representation.
        assert_eq!(writes[0].1, desired);
        let le = writes[0].1.le.as_ref().unwrap();
        assert_eq!(le.irk.as_deref(), Some("00112233445566778899AABBCCDDEEFF"));
        assert_eq!(le.irk_encoding.as_deref(), Some("windows"));
    }

    #[test]
    fn set_device_leaves_sc_local_mirroring_to_the_store() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        let mut desired = le_bond(DEVICE);
        let le = desired.le.as_mut().unwrap();
        le.peripheral_ltk = None;
        le.ltk.as_mut().unwrap().authenticated = Some(3);
        manager.set_device(ADAPTER, &desired).unwrap();
        let writes = store.writes();
        assert_eq!(writes.len(), 1);
        let written = writes[0].1.le.as_ref().unwrap();
        // The keychain store mirrors an SC key into Local Encryption itself.
        assert!(written.peripheral_ltk.is_none());
        assert_eq!(written.ltk.as_ref().unwrap().authenticated, Some(3));
    }

    #[test]
    fn set_device_rejects_an_unverified_irk_byte_order() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        let mut desired = le_bond(DEVICE);
        desired.le.as_mut().unwrap().irk_encoding = None;
        let error = manager.set_device(ADAPTER, &desired).unwrap_err().to_string();
        assert!(error.contains("unsupported byte order"), "{error}");
        assert!(store.writes().is_empty());
    }

    #[test]
    fn needs_update_compares_only_canonical_fields() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);
        let current = dual_bond(DEVICE);
        let mut desired = current.clone();

        desired.name = Some("Renamed".into());
        assert!(!manager.needs_update(&current, &desired));
        desired.name = None;
        desired.classic.as_mut().unwrap().key_type = 4;
        desired.classic.as_mut().unwrap().pin_length = 0;
        desired.classic.as_mut().unwrap().link_key = "22".repeat(16);
        desired.le.as_mut().unwrap().irk_encoding = None;
        desired.le.as_mut().unwrap().address_type = Some("static".into());
        assert!(!manager.needs_update(&current, &desired));

        // A macOS-order IRK is not a canonical value: the store already
        // reversed it while reading, so a reversed input is a real difference.
        let mut reversed = current.clone();
        reversed.le.as_mut().unwrap().irk =
            Some(store::reverse_key("00112233445566778899AABBCCDDEEFF").unwrap());
        assert!(manager.needs_update(&current, &reversed));

        let mut new_ltk = current.clone();
        new_ltk.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "CC".repeat(16);
        assert!(manager.needs_update(&current, &new_ltk));

        // For Secure Connections the local slot is derived from the device
        // key; only a legacy pairing has an independent peripheral key.
        let mut new_peripheral = current.clone();
        new_peripheral.le.as_mut().unwrap().peripheral_ltk.as_mut().unwrap().key =
            "DD".repeat(16);
        assert!(!manager.needs_update(&current, &new_peripheral));

        let mut legacy = current.clone();
        {
            let le = legacy.le.as_mut().unwrap();
            let ltk = le.ltk.as_mut().unwrap();
            ltk.authenticated = Some(1);
            ltk.ediv = Some(0xF920);
            ltk.rand = Some(0x1234_5678_9ABC_DEF0);
            let peripheral = le.peripheral_ltk.as_mut().unwrap();
            peripheral.authenticated = Some(1);
            peripheral.ediv = Some(0xF921);
            peripheral.rand = Some(0x0FED_CBA9_8765_4321);
        }
        let mut new_peripheral = legacy.clone();
        new_peripheral.le.as_mut().unwrap().peripheral_ltk.as_mut().unwrap().key =
            "DD".repeat(16);
        assert!(manager.needs_update(&legacy, &new_peripheral));

        let mut new_classic = current.clone();
        new_classic.classic.as_mut().unwrap().link_key = "33".repeat(16);
        assert!(manager.needs_update(&current, &new_classic));

        let empty = BluetoothDevice {
            mac_address: DEVICE.into(),
            name: Some("Only a name".into()),
            pending_deletion: None,
            classic: None,
            le: None,
        };
        assert!(!manager.needs_update(&current, &empty));
    }

    #[test]
    fn needs_update_accepts_both_secure_connections_storage_forms() {
        // Keychain read: no EDIV/RAND (real SC dumps omit them), shared file:
        // Linux/Windows canonical zeros. They are the same key.
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let keychain_manager = manager(&store, &probe);
        let current = le_bond(DEVICE);
        let mut shared = current.clone();
        let ltk = shared.le.as_mut().unwrap().ltk.as_mut().unwrap();
        ltk.authenticated = Some(3);
        ltk.ediv = Some(0);
        ltk.rand = Some(0);
        assert!(!keychain_manager.needs_update(&current, &shared));

        // Legacy plist read: only the MITM bit survived and EDIV/RAND were
        // dropped when the SC key was written. A stale legacy peripheral also
        // must not make the projection unstable.
        let store = FakeStore::default();
        store.with_storage_kind(StorageKind::Plist);
        let plist_manager = manager(&store, &probe);
        let mut plist_current = le_bond(DEVICE);
        {
            let le = plist_current.le.as_mut().unwrap();
            let ltk = le.ltk.as_mut().unwrap();
            ltk.authenticated = Some(1);
            ltk.ediv = None;
            ltk.rand = None;
            let peripheral = le.peripheral_ltk.as_mut().unwrap();
            peripheral.key = "BB".repeat(16);
            peripheral.authenticated = Some(0);
            peripheral.ediv = Some(0xF920);
            peripheral.rand = Some(0xFA4D_C65E_C545_FD85);
        }
        let mut desired = plist_current.clone();
        {
            let le = desired.le.as_mut().unwrap();
            let ltk = le.ltk.as_mut().unwrap();
            ltk.key = "AA".repeat(16);
            ltk.authenticated = Some(3);
            ltk.ediv = Some(0);
            ltk.rand = Some(0);
        }
        assert!(!plist_manager.needs_update(&plist_current, &desired));
    }

    #[test]
    fn needs_update_ignores_le_while_the_local_le_element_is_missing() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);
        let dual = dual_bond(DEVICE);
        let local = {
            let mut device = dual.clone();
            device.le = None;
            device
        };

        // The shared record gained LE keys but the Mac has no LE element and
        // cannot create one yet: LE differences alone must not schedule a
        // rewrite every cycle.
        assert!(!manager.needs_update(&local, &dual));

        // The Classic half is still compared.
        let mut changed_classic = dual.clone();
        changed_classic.classic.as_mut().unwrap().link_key = "33".repeat(16);
        assert!(manager.needs_update(&local, &changed_classic));

        // A plain Classic-only difference is still an update.
        let mut classic_desired = local.clone();
        classic_desired.classic.as_mut().unwrap().link_key = "44".repeat(16);
        assert!(manager.needs_update(&local, &classic_desired));
    }

    #[test]
    fn needs_update_compares_le_when_the_local_le_element_exists() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);
        let local = dual_bond(DEVICE);

        let mut changed_le = local.clone();
        changed_le.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "CC".repeat(16);
        assert!(manager.needs_update(&local, &changed_le));

        let mut changed_classic = local.clone();
        changed_classic.classic.as_mut().unwrap().link_key = "33".repeat(16);
        assert!(manager.needs_update(&local, &changed_classic));
        assert!(!manager.needs_update(&local, &local.clone()));
    }

    #[test]
    fn legacy_ltk_metadata_is_still_compared_literally() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);
        let mut current = le_bond(DEVICE);
        {
            let ltk = current.le.as_mut().unwrap().ltk.as_mut().unwrap();
            ltk.authenticated = Some(0);
            ltk.ediv = Some(0xF920);
            ltk.rand = Some(0x1234_5678_9ABC_DEF0);
        }
        let mut desired = current.clone();
        assert!(!manager.needs_update(&current, &desired));

        desired.le.as_mut().unwrap().ltk.as_mut().unwrap().rand =
            Some(0x0FED_CBA9_8765_4321);
        assert!(manager.needs_update(&current, &desired));

        let mut other_ediv = current.clone();
        other_ediv.le.as_mut().unwrap().ltk.as_mut().unwrap().ediv = Some(0xF921);
        assert!(manager.needs_update(&current, &other_ediv));
    }

    #[test]
    fn legacy_write_requires_sip_and_orders_stop_write_reboot() {
        let events = Arc::new(Mutex::new(Vec::new()));

        // SIP enabled: reading is fine, writing is refused before any command.
        let store = FakeStore::default();
        store.with_storage_kind(StorageKind::Plist);
        store.record_events(events.clone());
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )])
        .with_sip(SipStatus::Enabled);
        probe.record_events(events.clone());
        let mut sip_manager = manager(&store, &probe);
        let error = sip_manager
            .set_device(ADAPTER, &le_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(error.contains("System Integrity Protection"), "{error}");
        assert!(error.contains("reboot"), "{error}");
        assert!(store.writes().is_empty());
        assert!(events.lock().unwrap().is_empty());

        // SIP disabled: stop bluetoothd, write the plist, then only announce
        // the reboot. bluetoothd is never restarted by apply_pending.
        let events = Arc::new(Mutex::new(Vec::new()));
        let store = FakeStore::default();
        store.with_storage_kind(StorageKind::Plist);
        store.record_events(events.clone());
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )])
        .with_sip(SipStatus::Disabled);
        probe.record_events(events.clone());
        let mut write_manager = manager(&store, &probe);
        write_manager.set_device(ADAPTER, &le_bond(DEVICE)).unwrap();
        assert_eq!(&*events.lock().unwrap(), &["stop", "write"]);
        // A second write in the same batch does not stop it again.
        write_manager.set_device(ADAPTER, &le_bond(DEVICE)).unwrap();
        assert_eq!(&*events.lock().unwrap(), &["stop", "write", "write"]);
        write_manager.apply_pending().unwrap();
        assert_eq!(
            &*events.lock().unwrap(),
            &["stop", "write", "write", "reboot"]
        );
        assert_eq!(probe.restarts(), 0);

        // The next batch must stop bluetoothd again if it came back.
        probe.set_bluetoothd_running(true);
        write_manager.set_device(ADAPTER, &le_bond(DEVICE)).unwrap();
        assert_eq!(
            &*events.lock().unwrap(),
            &["stop", "write", "write", "reboot", "stop", "write"]
        );
    }

    #[test]
    fn legacy_write_fails_clearly_when_bluetoothd_cannot_be_stopped() {
        let store = FakeStore::default();
        store.with_storage_kind(StorageKind::Plist);
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )])
        .fail_stop("simulated stop failure");
        let mut manager = manager(&store, &probe);
        let error = manager
            .set_device(ADAPTER, &le_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(error.contains("simulated stop failure"), "{error}");
        assert!(store.writes().is_empty());
    }

    #[test]
    fn legacy_write_refuses_when_launchd_restarts_bluetoothd() {
        let store = FakeStore::default();
        store.with_storage_kind(StorageKind::Plist);
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let mut manager = manager(&store, &probe);
        manager.set_device(ADAPTER, &le_bond(DEVICE)).unwrap();
        assert_eq!(store.writes().len(), 1);
        // KeepAlive brought bluetoothd back between writes.
        probe.set_bluetoothd_running(true);
        let error = manager
            .set_device(ADAPTER, &le_bond(DEVICE))
            .unwrap_err()
            .to_string();
        assert!(error.contains("restarted by launchd"), "{error}");
        assert_eq!(store.writes().len(), 1);
    }

    #[test]
    fn bluetooth_off_with_a_non_empty_report_is_an_error() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter_with_state(
            Some(ADAPTER),
            Some("attrib_off"),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let error = manager(&store, &probe)
            .get_devices(ADAPTER)
            .unwrap_err()
            .to_string();
        assert!(error.contains("turned off"), "{error}");
    }

    #[test]
    fn plist_round_trip_converges_after_a_secure_connections_write() {
        use crate::macos::plist_store::PlistStore;

        let root = std::env::temp_dir().join(format!(
            "bluevein-macos-bt-sc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("com.apple.bluetoothd.plist");
        let mut root_value = plist::Dictionary::new();
        root_value.insert(
            "SMPDistributionKeys".into(),
            plist::Value::Dictionary(plist::Dictionary::new()),
        );
        plist::Value::Dictionary(root_value)
            .to_file_xml(&path)
            .unwrap();

        let mut store = PlistStore::with_path(path);
        let desired = le_bond(DEVICE);
        store.write_device(ADAPTER, &desired).unwrap();
        let current = store.read_device(DEVICE).unwrap().unwrap();

        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let manager = MacosBluetoothManager::for_test(Box::new(store), Box::new(probe));
        assert!(!manager.needs_update(&current, &desired));

        // The shared file still carries the Windows/Linux zeros.
        let mut shared = desired.clone();
        let ltk = shared.le.as_mut().unwrap().ltk.as_mut().unwrap();
        ltk.authenticated = Some(3);
        ltk.ediv = Some(0);
        ltk.rand = Some(0);
        assert!(!manager.needs_update(&current, &shared));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apply_pending_restarts_bluetooth_after_a_write_and_never_fails() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )])
        .with_restart_outcome(RestartOutcome::RebootRequired);
        let mut manager = manager(&store, &probe);
        manager.apply_pending().unwrap();
        assert_eq!(probe.restarts(), 0);
        manager.set_device(ADAPTER, &le_bond(DEVICE)).unwrap();
        manager.apply_pending().unwrap();
        assert_eq!(probe.restarts(), 1);
        // A failed restart is logged, not fatal, and is not retried.
        manager.apply_pending().unwrap();
        assert_eq!(probe.restarts(), 1);
    }

    #[test]
    fn remove_device_deletes_the_stored_keys() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())]);
        let mut manager = manager(&store, &probe);
        manager.remove_device(ADAPTER, DEVICE).unwrap();
        assert_eq!(
            store.deletes(),
            vec![(ADAPTER.to_string(), DEVICE.to_string())]
        );
        assert!(store.read_device(DEVICE).unwrap().is_none());
    }

    #[test]
    fn remove_device_reports_keys_that_survive() {
        let store = FakeStore::default();
        store.seed(le_bond(DEVICE));
        store.keep_keys_on_delete();
        let probe = FakeProbe::with_report(vec![adapter(Some(ADAPTER), Vec::new())]);
        let mut manager = manager(&store, &probe);
        let error = manager.remove_device(ADAPTER, DEVICE).unwrap_err().to_string();
        assert!(error.contains("still exist after removal"), "{error}");
    }

    #[test]
    fn import_missing_reason_explains_common_cases() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);

        let empty = BluetoothDevice {
            mac_address: DEVICE.into(),
            name: None,
            pending_deletion: None,
            classic: None,
            le: None,
        };
        let reason = manager.import_missing_reason(&empty).unwrap();
        assert!(reason.contains("no pairing keys"), "{reason}");

        let mut untagged = le_bond(DEVICE);
        untagged.le.as_mut().unwrap().irk_encoding = None;
        let reason = manager.import_missing_reason(&untagged).unwrap();
        assert!(reason.contains("IRK format"), "{reason}");

        let le_without_keys = BluetoothDevice {
            mac_address: DEVICE.into(),
            name: None,
            pending_deletion: None,
            classic: None,
            le: Some(LeKeys {
                address_type: Some("random".into()),
                ..Default::default()
            }),
        };
        let reason = manager.import_missing_reason(&le_without_keys).unwrap();
        assert!(reason.contains("no LTK or IRK"), "{reason}");

        let reason = manager.import_missing_reason(&le_bond(DEVICE)).unwrap();
        assert!(
            reason.contains("LE pairing creation is not supported yet"),
            "{reason}"
        );

        // A classic-only record is the supported import path; the reason must
        // not claim that the device has to be paired on macOS first.
        assert!(manager
            .import_missing_reason(&classic_bond(DEVICE))
            .is_none());

        // A dual-mode record is imported as Classic only (the LE half is
        // skipped by set_device), so it must not be blocked as a whole.
        assert!(manager
            .import_missing_reason(&dual_bond(DEVICE))
            .is_none());
    }

    #[test]
    fn update_reason_allows_dual_mode_without_a_local_le_element() {
        let store = FakeStore::default();
        let probe = FakeProbe::default();
        let manager = manager(&store, &probe);

        // The local bond has only Classic keys; the shared record is
        // dual-mode. The Classic half may be updated, the LE half is skipped.
        assert!(manager
            .update_reason(&classic_bond(DEVICE), &dual_bond(DEVICE))
            .is_none());
        // An LE-only shared record still cannot create the local LE bond.
        let reason = manager
            .update_reason(&classic_bond(DEVICE), &le_bond(DEVICE))
            .unwrap();
        assert!(reason.contains("LE pairing creation is not supported"), "{reason}");
    }

    #[test]
    fn controller_state_is_parsed_and_classified() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<array>
<dict>
    <key>_items</key>
    <array>
    <dict>
        <key>controller_properties</key>
        <dict>
            <key>controller_address</key><string>34:2E:B6:91:8B:26</string>
            <key>controller_state</key><string>attrib_off</string>
        </dict>
    </dict>
    </array>
</dict>
</array>
</plist>
"#;
        assert_eq!(
            parse_controller_state(xml).unwrap().as_deref(),
            Some("attrib_off")
        );
        assert_eq!(power_state_from(Some("attrib_off")), PowerState::Off);
        assert_eq!(power_state_from(Some("attrib_on")), PowerState::On);
        assert_eq!(power_state_from(None), PowerState::Unknown);
        assert_eq!(power_state_from(Some("something else")), PowerState::Unknown);
        let empty = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict/></plist>
"#;
        assert_eq!(parse_controller_state(empty).unwrap(), None);
    }

    #[test]
    fn classic_dump_and_local_address_are_parsed() {
        let dump = "keychain: \"/Library/Keychains/System.keychain\"\n\
                    version: 512\n\
                    class: \"genp\"\n\
                    attributes:\n\
                    \x20   \"acct\"<blob>=\"D1:02:38:A1:49:B0\"\n\
                    \x20   \"svce\"<blob>=\"MobileBluetooth\"\n\
                    class: \"genp\"\n\
                    attributes:\n\
                    \x20   \"acct\"<blob>=\"Random D1:02:38:A1:49:B0\"\n\
                    \x20   \"svce\"<blob>=\"BluetoothLE\"\n\
                    class: \"genp\"\n\
                    attributes:\n\
                    \x20   \"acct\"<blob>=\"F0:18:98:3E:E7:A8\"\n\
                    \x20   \"svce\"<blob>=\"MobileBluetooth\"\n";
        assert_eq!(
            parse_dump_keychain_accounts(dump, CLASSIC_SERVICE),
            vec![
                "D1:02:38:A1:49:B0".to_string(),
                "F0:18:98:3E:E7:A8".to_string()
            ]
        );

        let secret = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>LinkKey</key><string>BE-D3-24-C4-1B-6E-62-DD-3D-F9-C3-4E-42-60-8A-2E</string>
    <key>LocalAddress</key><string>f0:18:98:3e:e7:a8</string>
</dict>
</plist>
"#;
        let bytes = decode_secret_output(secret).unwrap();
        assert_eq!(
            local_address_from_classic_secret(&bytes)
                .unwrap()
                .as_deref(),
            Some("F0:18:98:3E:E7:A8")
        );

        let without = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>LinkKey</key><string>x</string></dict></plist>
"#;
        let bytes = decode_secret_output(without).unwrap();
        assert_eq!(local_address_from_classic_secret(&bytes).unwrap(), None);

        let invalid = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>LocalAddress</key><string>not-a-mac</string></dict></plist>
"#;
        let bytes = decode_secret_output(invalid).unwrap();
        assert!(local_address_from_classic_secret(&bytes).is_err());
    }

    #[test]
    fn csrk_metadata_from_the_store_is_exposed() {
        // The keychain store reads and writes CSRKs. They are passed through
        // unchanged; the shared projection still ignores sign counters because
        // their byte order is unverified.
        let store = FakeStore::default();
        let mut device = le_bond(DEVICE);
        device.le.as_mut().unwrap().csrk_local =
            Some(CsrkKey::new("CC".repeat(16)));
        store.seed(device);
        let probe = FakeProbe::with_report(vec![adapter(
            Some(ADAPTER),
            vec![device_info(None, Some(DEVICE))],
        )]);
        let manager = manager(&store, &probe);
        let read = manager.get_devices(ADAPTER).unwrap();
        assert!(read[0].le.as_ref().unwrap().csrk_local.is_some());
    }
}
