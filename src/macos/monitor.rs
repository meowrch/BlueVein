//! Polling monitor for macOS (the same design as the Windows backend).
//!
//! Linux can use inotify on BlueZ files; macOS has no equivalent, publicly
//! documented change notification for System.keychain or bluetoothd
//! preferences. Polling `system_profiler` plus the key store every second is
//! the simplest cross-version approach. Removals are confirmed after three
//! seconds and the shared EFI state is imported every thirty seconds.

use crate::bluetooth::BluetoothDevice;
use crate::log;
use crate::sync::SyncManager;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

type Snapshot = HashMap<(String, String), BluetoothDevice>;

pub(super) fn changed_devices(old: &Snapshot, new: &Snapshot) -> Vec<(String, String)> {
    new.iter()
        .filter(|(id, device)| old.get(*id) != Some(*device))
        .map(|(id, _)| id.clone())
        .collect()
}

/// A removal may only be concluded from a snapshot that actually observed
/// devices. An empty snapshot is what Bluetooth-off, a crashed bluetoothd or a
/// partially failed key-store read look like; treating it as "everything was
/// unpaired" would publish deletion markers for live bonds. A controller that
/// disappeared from a non-empty snapshot is treated the same way.
fn removal_scan_allowed(previous: &Snapshot, current: &Snapshot) -> bool {
    if current.is_empty() {
        return false;
    }
    let current_adapters: HashSet<&str> = current
        .keys()
        .map(|(adapter, _)| adapter.as_str())
        .collect();
    previous
        .keys()
        .all(|(adapter, _)| current_adapters.contains(adapter.as_str()))
}

/// How long a device must be missing from the merged snapshot before removal is
/// confirmed. Tests use a short period so removal paths do not take seconds.
#[cfg(not(test))]
const REMOVAL_CONFIRMATION: Duration = Duration::from_secs(3);
#[cfg(test)]
const REMOVAL_CONFIRMATION: Duration = Duration::from_millis(150);

/// Poll interval for the local snapshot. Tests use a short interval so the
/// error-then-recovery path does not take seconds.
#[cfg(not(test))]
const POLL_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(test)]
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// How often a failed startup synchronization is retried while monitoring.
/// Bluetooth-off and other temporary snapshot errors recover on their own; the
/// retry runs without a daemon restart.
#[cfg(not(test))]
const INITIAL_RETRY_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(test)]
const INITIAL_RETRY_INTERVAL: Duration = Duration::from_millis(10);

/// Serialize local exports and EFI imports, exactly like the Windows monitor.
///
/// `retry_initial_sync` is true when the startup synchronization failed (for
/// example because Bluetooth was turned off). The daemon must not exit for a
/// temporary condition: this loop keeps polling the local snapshot and retries
/// the complete synchronization once Bluetooth is readable again.
pub fn monitor_bluetooth_changes(
    mut sync_manager: SyncManager,
    running: Arc<AtomicBool>,
    mut retry_initial_sync: bool,
) -> Result<(), Box<dyn Error>> {
    log!("[BlueVein] Monitoring Classic and LE records");
    let mut previous = Snapshot::new();
    let mut baseline_ready = false;
    let mut last_initial_sync_attempt: Option<Instant> = None;
    let mut missing: HashMap<(String, String), (BluetoothDevice, Instant)> = HashMap::new();
    let mut last_import = Instant::now();
    let mut snapshot_error: Option<(String, Instant)> = None;
    let mut refresh_after_import = false;
    let mut empty_snapshot_logged = false;
    let stopped = || !running.load(Ordering::Relaxed) || super::shutdown_requested();
    while !stopped() {
        thread::sleep(POLL_INTERVAL);
        // Check again after the wait so a stop request is honored within one
        // poll interval instead of after a whole iteration.
        if stopped() {
            break;
        }
        let current = match sync_manager.local_snapshot() {
            Ok(state) => {
                if snapshot_error.take().is_some() {
                    log!("[BlueVein] Local snapshot recovered");
                }
                state
            }
            Err(error) => {
                let message = error.to_string();
                if snapshot_error
                    .as_ref()
                    .is_none_or(|(old, since)| {
                        old != &message || since.elapsed() >= Duration::from_secs(60)
                    })
                {
                    log!(
                        "[BlueVein] Local snapshot failed (unchanged errors repeat at most once per minute): {}",
                        message
                    );
                    snapshot_error = Some((message, Instant::now()));
                }
                continue;
            }
        };
        if retry_initial_sync
            && last_initial_sync_attempt
                .is_none_or(|attempt| attempt.elapsed() >= INITIAL_RETRY_INTERVAL)
        {
            last_initial_sync_attempt = Some(Instant::now());
            log!("[BlueVein] Retrying the initial bidirectional sync...");
            match sync_manager.sync_bidirectional() {
                Ok(()) => {
                    if stopped() {
                        break;
                    }
                    retry_initial_sync = false;
                    log!("[BlueVein] Initial synchronization recovered");
                }
                Err(error)
                    if error
                        .downcast_ref::<crate::sync::UnfinishedRemovals>()
                        .is_some() =>
                {
                    if stopped() {
                        break;
                    }
                    // Partially completed but published; the next cycle retries
                    // the removals, exactly like a normal startup.
                    retry_initial_sync = false;
                    log!("[BlueVein] Continuing after {}", error);
                }
                Err(error) => {
                    if stopped() {
                        break;
                    }
                    log!(
                        "[BlueVein] Initial synchronization still failing (retried at most every {} seconds): {}",
                        INITIAL_RETRY_INTERVAL.as_secs(),
                        error
                    );
                }
            }
            // The retry may have imported keys; refresh the baseline from the
            // store and skip diffing this tick so imports are not exported back.
            if stopped() {
                break;
            }
            match sync_manager.local_snapshot() {
                Ok(state) => previous = state,
                Err(error) => {
                    let message = error.to_string();
                    log!(
                        "[BlueVein] Local snapshot failed after the initial sync retry: {}",
                        message
                    );
                    snapshot_error = Some((message, Instant::now()));
                    continue;
                }
            }
            baseline_ready = true;
            missing.clear();
            continue;
        }
        if !baseline_ready {
            // First readable snapshot: it becomes the diff baseline instead of
            // being mistaken for a batch of new pairings.
            previous = current;
            baseline_ready = true;
            missing.clear();
            continue;
        }
        let removals_allowed = removal_scan_allowed(&previous, &current);
        if !removals_allowed {
            if !previous.is_empty() || !empty_snapshot_logged {
                log!(
                    "[BlueVein] Local snapshot is incomplete (empty or a controller disappeared); skipping removal detection to avoid false deletion markers"
                );
            }
            empty_snapshot_logged = true;
            // Forget pending candidates: previous becomes current below. If a
            // device really disappeared, it must first be observed again.
            missing.clear();
        } else {
            empty_snapshot_logged = false;
        }
        if refresh_after_import {
            // Imported writes must not be mistaken for new local pairings.
            previous = current;
            refresh_after_import = false;
            continue;
        }
        let mut exported = true;
        for (adapter, device) in changed_devices(&previous, &current) {
            if let Err(error) = sync_manager.handle_device_change(&adapter, &device) {
                log!("[BlueVein] Local export failed; deferring EFI import: {}", error);
                exported = false;
            }
        }
        if !exported {
            continue;
        }
        if removals_allowed {
            for (id, old_device) in &previous {
                if !current.contains_key(id) {
                    missing
                        .entry(id.clone())
                        .or_insert_with(|| (old_device.clone(), Instant::now()));
                }
            }
            missing.retain(|id, _| !current.contains_key(id));
            let ready: Vec<_> = missing
                .iter()
                .filter(|(_, (_, since))| since.elapsed() >= REMOVAL_CONFIRMATION)
                .map(|(id, (device, _))| (id.clone(), device.clone()))
                .collect();
            if !ready.is_empty() {
                // The snapshot merges system_profiler with the key store, so a
                // keychain/plist-only device is a first-class bond. Re-read the
                // merged snapshot before publishing a marker: a device that is
                // still stored (even if the OS does not list it) must not be
                // treated as unpaired because one poll omitted it.
                match sync_manager.local_snapshot() {
                    Ok(fresh) if removal_scan_allowed(&current, &fresh) => {
                        for ((adapter, mac), old_device) in ready {
                            if fresh.contains_key(&(adapter.clone(), mac.clone())) {
                                log!(
                                    "[BlueVein] {} is still present in the local snapshot; skipping deletion marker (incomplete local snapshot)",
                                    mac
                                );
                                missing.remove(&(adapter, mac));
                                continue;
                            }
                            match sync_manager.handle_device_removal(
                                &adapter,
                                &mac,
                                &old_device,
                            ) {
                                Ok(()) => {
                                    missing.remove(&(adapter, mac));
                                }
                                Err(error) => log!(
                                    "[BlueVein] Deferred deletion marker for {}: {}",
                                    mac,
                                    error
                                ),
                            }
                        }
                    }
                    Ok(_) => {
                        log!(
                            "[BlueVein] Local snapshot became empty or lost a controller while confirming removals; deferring deletion markers"
                        );
                        // Forget candidates: a real removal is observed again
                        // from a complete snapshot.
                        missing.clear();
                    }
                    Err(error) => {
                        log!(
                            "[BlueVein] Cannot re-read the local key store ({}); deferring deletion markers",
                            error
                        );
                        // previous becomes current below, so a transient
                        // failure is not retried every second.
                        missing.clear();
                    }
                }
            }
        }
        previous = current;
        if last_import.elapsed() >= Duration::from_secs(30) {
            if let Err(error) = sync_manager.check_efi_changes() {
                log!("[BlueVein] EFI import failed: {}", error);
            }
            refresh_after_import = true;
            match sync_manager.local_snapshot() {
                Ok(state) => {
                    if snapshot_error.take().is_some() {
                        log!("[BlueVein] Local snapshot recovered");
                    }
                    previous = state;
                    refresh_after_import = false;
                }
                Err(error) => {
                    let message = error.to_string();
                    if snapshot_error
                        .as_ref()
                        .is_none_or(|(old, since)| {
                            old != &message || since.elapsed() >= Duration::from_secs(60)
                        })
                    {
                        log!(
                            "[BlueVein] Local snapshot failed after EFI import (unchanged errors repeat at most once per minute): {}",
                            message
                        );
                        snapshot_error = Some((message, Instant::now()));
                    }
                }
            }
            last_import = Instant::now();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::{BluetoothDevice, ClassicKeys, LeLongTermKey};
    use crate::config::BlueVeinConfig;
    use crate::efi::{ConfigStore, EfiError};
    use crate::sync::SyncManager;
    use std::sync::Mutex;

    fn snapshot(key: &str) -> Snapshot {
        let device = BluetoothDevice::le_with_ltk(
            "AA:BB:CC:DD:EE:FF".into(),
            LeLongTermKey {
                key: key.repeat(16),
                authenticated: Some(1),
                enc_size: Some(16),
                ediv: Some(0),
                rand: Some(0),
            },
        );
        HashMap::from([(
            ("00:11:22:33:44:55".into(), device.mac_address.clone()),
            device,
        )])
    }

    #[test]
    fn detects_le_only_pairing_and_rekey_without_classic_changes() {
        let old = snapshot("11");
        assert_eq!(changed_devices(&Snapshot::new(), &old).len(), 1);
        assert_eq!(changed_devices(&old, &snapshot("22")).len(), 1);
        assert!(changed_devices(&old, &old).is_empty());
    }

    #[test]
    fn detects_irk_change_with_unchanged_classic_key() {
        let mut old = snapshot("11");
        let device = old.values_mut().next().unwrap();
        device.classic = Some(crate::bluetooth::ClassicKeys::new("33".repeat(16)));
        device.le = Some(crate::bluetooth::LeKeys {
            irk: Some("44".repeat(16)),
            ..Default::default()
        });
        let mut new = old.clone();
        new.values_mut().next().unwrap().le.as_mut().unwrap().irk = Some("55".repeat(16));
        assert_eq!(changed_devices(&old, &new).len(), 1);
    }

    #[test]
    fn empty_or_controllerless_snapshot_disables_removal_detection() {
        let previous = snapshot("11");
        assert!(!removal_scan_allowed(&Snapshot::new(), &Snapshot::new()));
        assert!(!removal_scan_allowed(&previous, &Snapshot::new()));
        assert!(removal_scan_allowed(&previous, &snapshot("22")));

        // A snapshot that lost a previously seen controller is incomplete too.
        let other_adapter: Snapshot = previous
            .iter()
            .map(|((_, mac), device)| {
                (
                    ("AA:BB:CC:DD:EE:00".to_string(), mac.clone()),
                    device.clone(),
                )
            })
            .collect();
        assert!(!removal_scan_allowed(&previous, &other_adapter));
        assert!(!removal_scan_allowed(&other_adapter, &previous));
    }

    // --- Daemon behavior when Bluetooth is off (VM test, problem 2) ---

    fn le_device(mac: &str, key: &str) -> BluetoothDevice {
        BluetoothDevice::le_with_ltk(
            mac.into(),
            LeLongTermKey {
                key: key.repeat(16),
                authenticated: Some(1),
                enc_size: Some(16),
                ediv: Some(0),
                rand: Some(0),
            },
        )
    }

    /// A classic-only device, exactly what a keychain item looks like when the
    /// device is switched off and system_profiler does not list it.
    fn classic_device(mac: &str) -> BluetoothDevice {
        BluetoothDevice {
            mac_address: mac.into(),
            name: Some(mac.into()),
            pending_deletion: None,
            classic: Some(ClassicKeys::new("11".repeat(16))),
            le: None,
        }
    }

    struct MonitorState {
        power_off: bool,
        snapshot_attempts: usize,
        shared_writes: usize,
        local_writes: usize,
        activations: usize,
        devices: Vec<BluetoothDevice>,
        shared: BlueVeinConfig,
        /// One-shot simulation of a transient omission from the merged
        /// snapshot (the key is still stored).
        hide_once: Option<String>,
        hidden_served: usize,
    }

    impl Default for MonitorState {
        fn default() -> Self {
            Self {
                power_off: false,
                snapshot_attempts: 0,
                shared_writes: 0,
                local_writes: 0,
                activations: 0,
                // Matches the old fixed fake: one LE device is visible.
                devices: vec![le_device("AA:BB:CC:DD:EE:FF", "11")],
                shared: BlueVeinConfig::new(),
                hide_once: None,
                hidden_served: 0,
            }
        }
    }

    struct MonitorBackend(Arc<Mutex<MonitorState>>);

    impl crate::bluetooth::BluetoothManager for MonitorBackend {
        fn get_adapters(&self) -> Result<Vec<String>, Box<dyn Error>> {
            let mut state = self.0.lock().unwrap();
            state.snapshot_attempts += 1;
            if state.power_off {
                return Err(
                    "Bluetooth is turned off on this Mac; turn Bluetooth on before BlueVein reads or imports pairing keys"
                        .into(),
                );
            }
            Ok(vec!["00:11:22:33:44:55".into()])
        }
        fn get_devices(&self, _: &str) -> Result<Vec<BluetoothDevice>, Box<dyn Error>> {
            let mut state = self.0.lock().unwrap();
            if state.power_off {
                return Err(
                    "Bluetooth is turned off on this Mac; turn Bluetooth on before BlueVein reads or imports pairing keys"
                        .into(),
                );
            }
            let mut devices = state.devices.clone();
            if let Some(hidden) = state.hide_once.take() {
                devices.retain(|device| device.mac_address != hidden);
                state.hidden_served += 1;
            }
            Ok(devices)
        }
        fn get_device(&self, _: &str, mac: &str) -> Result<BluetoothDevice, Box<dyn Error>> {
            self.0
                .lock()
                .unwrap()
                .devices
                .iter()
                .find(|device| device.mac_address == mac)
                .cloned()
                .ok_or_else(|| "missing".into())
        }
        fn set_device(&mut self, _: &str, device: &BluetoothDevice) -> Result<(), Box<dyn Error>> {
            let mut state = self.0.lock().unwrap();
            state.local_writes += 1;
            state
                .devices
                .retain(|local| local.mac_address != device.mac_address);
            state.devices.push(device.clone());
            Ok(())
        }
        fn remove_device(&mut self, _: &str, mac: &str) -> Result<(), Box<dyn Error>> {
            self.0
                .lock()
                .unwrap()
                .devices
                .retain(|device| device.mac_address != mac);
            Ok(())
        }
        fn apply_pending(&mut self) -> Result<(), Box<dyn Error>> {
            self.0.lock().unwrap().activations += 1;
            Ok(())
        }
    }

    struct MonitorStore(Arc<Mutex<MonitorState>>);

    impl ConfigStore for MonitorStore {
        fn read(&self) -> Result<BlueVeinConfig, EfiError> {
            Ok(self.0.lock().unwrap().shared.clone())
        }
        fn write(&mut self, config: &BlueVeinConfig) -> Result<(), EfiError> {
            let mut state = self.0.lock().unwrap();
            state.shared = config.clone();
            state.shared_writes += 1;
            Ok(())
        }
        fn display_name(&self) -> &str {
            "monitor test"
        }
    }

    fn monitor_manager(state: &Arc<Mutex<MonitorState>>) -> SyncManager {
        SyncManager::with_test_store(
            Box::new(MonitorBackend(state.clone())),
            Box::new(MonitorStore(state.clone())),
        )
    }

    fn wait_for(state: &Arc<Mutex<MonitorState>>, what: &str, predicate: impl Fn(&MonitorState) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if predicate(&state.lock().unwrap()) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("{what} did not happen within 5 seconds");
    }

    #[test]
    fn bluetooth_off_is_retried_and_recovers_without_a_restart() {
        let state = Arc::new(Mutex::new(MonitorState {
            power_off: true,
            ..Default::default()
        }));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, true).map_err(|error| error.to_string())
            })
        };
        // Several polls must report a snapshot error without ending the loop.
        wait_for(&state, "three failed snapshots", |state| {
            state.snapshot_attempts >= 3
        });
        assert!(
            !handle.is_finished(),
            "the monitor exited while Bluetooth was off"
        );
        // Turning Bluetooth on is enough: no daemon restart, the startup sync
        // is retried and the shared config is published again.
        state.lock().unwrap().power_off = false;
        wait_for(&state, "a successful initial sync", |state| {
            state.shared_writes > 0
        });
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(
            result.is_ok(),
            "monitor ended with an error: {:?}",
            result.err().map(|error| error.to_string())
        );
    }

    #[test]
    fn running_flag_at_start_does_not_cancel_the_monitor_sync_iteration() {
        // Regression: the daemon passes `running == true` and the monitor's
        // startup sync used to interpret it as an already requested shutdown,
        // so this iteration published nothing. The fake backend/store count
        // both the snapshot and the EFI write.
        let state = Arc::new(Mutex::new(MonitorState::default()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, true).map_err(|error| error.to_string())
            })
        };
        wait_for(&state, "the first sync iteration to publish EFI", |state| {
            state.snapshot_attempts >= 1 && state.shared_writes >= 1
        });
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(result.is_ok(), "monitor ended with an error: {result:?}");
        assert!(state.lock().unwrap().shared_writes >= 1);
    }

    #[test]
    fn a_stop_request_is_honored_within_one_poll_interval() {
        let state = Arc::new(Mutex::new(MonitorState::default()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, false).map_err(|error| error.to_string())
            })
        };
        wait_for(&state, "a first snapshot", |state| state.snapshot_attempts >= 1);
        let stopped_at = Instant::now();
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(result.is_ok());
        assert!(
            stopped_at.elapsed() < Duration::from_secs(2),
            "the monitor did not stop promptly: {:?}",
            stopped_at.elapsed()
        );
    }

    fn shared_config(devices: &[BluetoothDevice]) -> BlueVeinConfig {
        let mut config = BlueVeinConfig::new();
        for device in devices {
            config.update_device("00:11:22:33:44:55".into(), device.clone());
        }
        config
    }

    fn pending_deletion(state: &MonitorState, mac: &str) -> bool {
        state
            .shared
            .get_device("00:11:22:33:44:55", mac)
            .and_then(|device| device.pending_deletion.as_ref())
            .is_some()
    }

    #[test]
    fn monitor_keeps_a_stored_device_that_system_profiler_never_lists() {
        // A classic bond whose device is switched off: only the key store
        // knows it, and it must stay in the snapshot (no deletion marker).
        let device = classic_device("AA:BB:CC:DD:EE:FF");
        let state = Arc::new(Mutex::new(MonitorState {
            devices: vec![device.clone()],
            shared: shared_config(&[device]),
            ..Default::default()
        }));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, false).map_err(|error| error.to_string())
            })
        };
        wait_for(&state, "five stable snapshots", |state| {
            state.snapshot_attempts >= 5
        });
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(result.is_ok(), "monitor ended with an error: {result:?}");
        let state = state.lock().unwrap();
        assert_eq!(state.shared_writes, 0);
        assert!(!pending_deletion(&state, "AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn monitor_skips_a_removal_when_the_device_is_still_stored() {
        // One poll omits the device but the store still has it. The recheck
        // must re-read the merged snapshot and not publish a deletion marker.
        let kept = le_device("AA:BB:CC:DD:EE:FF", "11");
        let other = le_device("11:22:33:44:55:66", "22");
        let state = Arc::new(Mutex::new(MonitorState {
            devices: vec![kept.clone(), other.clone()],
            shared: shared_config(&[kept.clone(), other]),
            ..Default::default()
        }));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, false).map_err(|error| error.to_string())
            })
        };
        wait_for(&state, "a baseline", |state| state.snapshot_attempts >= 2);
        state.lock().unwrap().hide_once = Some(kept.mac_address.clone());
        wait_for(&state, "the transient omission", |state| {
            state.hidden_served >= 1
        });
        thread::sleep(Duration::from_millis(500));
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(result.is_ok(), "monitor ended with an error: {result:?}");
        let state = state.lock().unwrap();
        assert_eq!(state.shared_writes, 0);
        assert!(!pending_deletion(&state, &kept.mac_address));
    }

    #[test]
    fn monitor_marks_a_removal_when_the_stored_item_disappears() {
        // The user unpaired one device in macOS: it is gone from the merged
        // snapshot while another device keeps the snapshot non-empty.
        let keep = le_device("AA:BB:CC:DD:EE:FF", "11");
        let gone = classic_device("11:22:33:44:55:66");
        let state = Arc::new(Mutex::new(MonitorState {
            devices: vec![keep.clone(), gone.clone()],
            shared: shared_config(&[keep.clone(), gone.clone()]),
            ..Default::default()
        }));
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let running = running.clone();
            let sync = monitor_manager(&state);
            thread::spawn(move || {
                monitor_bluetooth_changes(sync, running, false).map_err(|error| error.to_string())
            })
        };
        wait_for(&state, "a baseline", |state| state.snapshot_attempts >= 2);
        state
            .lock()
            .unwrap()
            .devices
            .retain(|device| device.mac_address != gone.mac_address);
        wait_for(&state, "a deletion marker", |state| {
            pending_deletion(state, &gone.mac_address)
        });
        running.store(false, Ordering::Relaxed);
        let result = handle.join().unwrap();
        assert!(result.is_ok(), "monitor ended with an error: {result:?}");
        let state = state.lock().unwrap();
        assert!(!pending_deletion(&state, &keep.mac_address));
    }
}
