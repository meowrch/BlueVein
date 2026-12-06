//! macOS 10.13-11 storage: root's bluetoothd preferences plist
//! (`/private/var/root/Library/Preferences/com.apple.bluetoothd.plist`).
//!
//! * `LinkKeys` / `SMPDistributionKeys`: adapter -> device -> data/dictionary.
//! * Classic link keys are reversed relative to Windows and BlueZ.
//! * LE `LTK` bytes are stored as-is, `EDIV`/`RAND` are little-endian, and
//!   `IRK` is reversed relative to Windows.
//! * `MITMProtection` is the only security flag the plist stores: it maps to
//!   LTK type 0/1 (legacy Just Works / legacy MITM). Secure Connections has
//!   no confirmed representation on 10.13-11 — real dumps simply lack
//!   `EDIV`/`RAND` and the type is lost when reading such a record back.
//!
//! Unknown top-level keys, unknown record fields, other adapters and other
//! devices are preserved: the file is read, the target records are mutated,
//! and the whole tree is written back. A failed write restores the original
//! file bytes, so a classic+LE update cannot leave a half-written plist.
//!
//! bluetoothd/cfprefsd can overwrite a directly edited plist while they are
//! running. The daemon should be restarted or, on 10.13-11, the Mac rebooted;
//! the apply procedure (Bluetooth off -> edit -> restart/reboot) belongs to
//! the service agent.

use crate::bluetooth::{
    is_valid_mac_hex, normalize_mac, BluetoothDevice, ClassicKeys, LeKeys,
};
use crate::log;
use plist::{Dictionary, Value};
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::store::{
    address_type_or_error, link_key_from_store, link_key_to_store, ltk_encryption_fields,
    ltk_from_store, plist_address, projection_for, reverse_key, KeyStore, StorageKind,
};

pub const BLUETOOTHD_PLIST: &str =
    "/private/var/root/Library/Preferences/com.apple.bluetoothd.plist";

/// bluetoothd preferences-backed store used on macOS 10.13-11.
pub struct PlistStore {
    path: PathBuf,
}

impl PlistStore {
    pub fn new() -> Self {
        Self {
            path: PathBuf::from(BLUETOOTHD_PLIST),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_path(path: PathBuf) -> Self {
        Self { path }
    }

    fn read_value(&self) -> Result<Option<Value>, Box<dyn Error>> {
        if !self.path.exists() {
            return Ok(None);
        }
        Value::from_file(&self.path)
            .map(Some)
            .map_err(|error| format!("Cannot read {}: {error}", self.path.display()).into())
    }

    fn write_value(&self, value: &Value) -> Result<(), Box<dyn Error>> {
        // Keep the exact previous file so a failed rename/serialization can be
        // rolled back instead of leaving a half-applied classic+LE update.
        apply_file_update(&self.path, value, write_plist_atomic, write_bytes_atomic)
    }
}

impl Default for PlistStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply a new plist tree, restoring the previous file if the write fails.
/// The writer and restorer are parameters so tests can inject failures
/// without touching real permissions; production passes the atomic helpers.
fn apply_file_update<W, R>(
    path: &Path,
    value: &Value,
    write: W,
    restore: R,
) -> Result<(), Box<dyn Error>>
where
    W: Fn(&Path, &Value) -> Result<(), Box<dyn Error>>,
    R: Fn(&Path, &[u8]) -> Result<(), Box<dyn Error>>,
{
    let original = match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!("Cannot read {}: {error}", path.display()).into());
        }
    };
    match write(path, value) {
        Ok(()) => Ok(()),
        Err(write_error) => {
            let Some(original) = original else {
                return Err(format!(
                    "Cannot write {}: {write_error}. The file did not exist before, so there \
                     was nothing to restore",
                    path.display()
                )
                .into());
            };
            match restore(path, &original) {
                Ok(()) => Err(format!(
                    "Cannot write {}: {write_error}. The original plist was restored",
                    path.display()
                )
                .into()),
                Err(restore_error) => Err(format!(
                    "Cannot write {}: {write_error}. Restoring the original plist also failed: \
                     {restore_error}. The bluetoothd preferences file may be missing or \
                     incomplete; restore it from a backup or re-pair the devices",
                    path.display()
                )
                .into()),
            }
        }
    }
}

fn find_entry<'a>(dictionary: &'a Dictionary, target: &str) -> Option<(&'a String, &'a Value)> {
    dictionary
        .iter()
        .find(|(key, _)| normalize_mac(key) == target)
}

fn find_key(dictionary: &Dictionary, target: &str) -> Option<String> {
    find_entry(dictionary, target).map(|(key, _)| key.clone())
}

/// Adapter sub-dictionary of `LinkKeys`/`SMPDistributionKeys`, matching the
/// adapter address with the usual separator/case normalization.
fn adapter_section<'a>(
    root: &'a Dictionary,
    section: &str,
    adapter_mac: &str,
) -> Option<&'a Dictionary> {
    let section = root.get(section)?.as_dictionary()?;
    let key = find_key(section, &normalize_mac(adapter_mac))?;
    section.get(&key)?.as_dictionary()
}

fn entry(
    dictionary: &mut Dictionary,
    key: String,
) -> Result<&mut Dictionary, Box<dyn Error>> {
    if !dictionary.contains_key(&key) {
        dictionary.insert(key.clone(), Value::Dictionary(Dictionary::new()));
    }
    dictionary
        .get_mut(&key)
        .and_then(Value::as_dictionary_mut)
        .ok_or_else(|| format!("{key} entry is not a dictionary").into())
}

fn section<'a>(
    root: &'a mut Dictionary,
    key: &str,
) -> Result<&'a mut Dictionary, Box<dyn Error>> {
    if !root.contains_key(key) {
        root.insert(key.to_string(), Value::Dictionary(Dictionary::new()));
    }
    root.get_mut(key)
        .and_then(Value::as_dictionary_mut)
        .ok_or_else(|| format!("{key} is not a dictionary").into())
}

fn data<'a>(dictionary: &'a Dictionary, key: &str) -> Option<&'a [u8]> {
    dictionary.get(key).and_then(Value::as_data)
}

fn first_byte(data: Option<&[u8]>, name: &str) -> Result<Option<u8>, Box<dyn Error>> {
    match data {
        None => Ok(None),
        Some([]) => Err(format!("{name} is empty").into()),
        Some(bytes) => Ok(Some(bytes[0])),
    }
}

fn le_u16(data: Option<&[u8]>, name: &str) -> Result<Option<u16>, Box<dyn Error>> {
    match data {
        None => Ok(None),
        Some(bytes) if bytes.len() == 2 => Ok(Some(u16::from_le_bytes([bytes[0], bytes[1]]))),
        Some(_) => Err(format!("{name} has invalid length (expected 2 bytes)").into()),
    }
}

fn le_u64(data: Option<&[u8]>, name: &str) -> Result<Option<u64>, Box<dyn Error>> {
    match data {
        None => Ok(None),
        Some(bytes) if bytes.len() == 8 => {
            let mut value = [0u8; 8];
            value.copy_from_slice(bytes);
            Ok(Some(u64::from_le_bytes(value)))
        }
        Some(_) => Err(format!("{name} has invalid length (expected 8 bytes)").into()),
    }
}

fn classic_from_data(data: &[u8]) -> Result<ClassicKeys, Box<dyn Error>> {
    if data.len() != 16 {
        return Err(format!(
            "LinkKey has invalid length: expected 16 bytes, got {}",
            data.len()
        )
        .into());
    }
    // The legacy plist stores link keys reversed relative to Windows/BlueZ.
    let link_key = link_key_from_store(&hex::encode_upper(data), true)?;
    Ok(ClassicKeys {
        link_key,
        // The legacy plist does not store a link-key type.
        key_type: 4,
        pin_length: 0,
    })
}

fn mitm_protection(record: &Dictionary) -> bool {
    match record.get("MITMProtection") {
        Some(Value::Boolean(value)) => *value,
        Some(value) => value.as_unsigned_integer().is_some_and(|value| value != 0),
        None => false,
    }
}

fn address_type(record: &Dictionary) -> Option<&'static str> {
    match record.get("AddressType").and_then(Value::as_unsigned_integer) {
        Some(1) => Some("random"),
        Some(_) => Some("public"),
        None => None,
    }
}

fn le_from_record(record: &Dictionary) -> Result<Option<LeKeys>, Box<dyn Error>> {
    let Some(ltk_data) = data(record, "LTK") else {
        // A host-only record (`LocalLTK` without `LTK`) is not the device LTK.
        return Ok(None);
    };
    if ltk_data.len() != 16 {
        return Err(format!(
            "LTK has invalid length: expected 16 bytes, got {}",
            ltk_data.len()
        )
        .into());
    }
    let enc_size = first_byte(data(record, "LTKLength"), "LTKLength")?;
    let ediv = le_u16(data(record, "EDIV"), "EDIV")?;
    let rand = le_u64(data(record, "RAND"), "RAND")?;
    // The legacy plist only stores the MITM bit; Secure Connections has no
    // dedicated representation here (see the module docs).
    let key_type = Some(if mitm_protection(record) { 1 } else { 0 });
    let ltk = ltk_from_store(ltk_data, key_type, enc_size, ediv, rand)?;
    let mut le = LeKeys {
        ltk: Some(ltk.clone()),
        irk_encoding: Some("windows".into()),
        address_type: address_type(record).map(str::to_string),
        ..Default::default()
    };
    if let Some(local_ltk) = data(record, "LocalLTK") {
        if local_ltk.len() != 16 {
            return Err(format!(
                "LocalLTK has invalid length: expected 16 bytes, got {}",
                local_ltk.len()
            )
            .into());
        }
        let local_size = first_byte(data(record, "LocalLTKLength"), "LocalLTKLength")?;
        let local_ediv = le_u16(data(record, "LocalEDIV"), "LocalEDIV")?;
        let local_rand = le_u64(data(record, "LocalRAND"), "LocalRAND")?;
        le.peripheral_ltk = Some(ltk_from_store(
            local_ltk,
            key_type,
            local_size,
            local_ediv,
            local_rand,
        )?);
    }
    if let Some(irk) = data(record, "IRK") {
        if irk.len() != 16 {
            return Err(format!(
                "IRK has invalid length: expected 16 bytes, got {}",
                irk.len()
            )
            .into());
        }
        let mut reversed = irk.to_vec();
        reversed.reverse();
        le.irk = Some(hex::encode_upper(reversed));
    }
    Ok(Some(le))
}

fn data_value(bytes: Vec<u8>) -> Value {
    Value::Data(bytes)
}

/// Write the host-side (`Mac as peripheral`) LTK. Secure Connections has no
/// EDIV/RAND, and stale legacy values must not survive the update.
fn write_local_encryption(
    record: &mut Dictionary,
    ltk: &crate::bluetooth::LeLongTermKey,
    kind: u8,
) -> Result<(), Box<dyn Error>> {
    let (key, enc_size, _, ediv, rand) = ltk_encryption_fields(ltk)?;
    record.insert("LocalLTK".into(), data_value(key));
    record.insert("LocalLTKLength".into(), data_value(vec![enc_size]));
    if kind < 2 {
        match ediv {
            Some(ediv) => {
                record.insert("LocalEDIV".into(), data_value(ediv.to_le_bytes().to_vec()));
            }
            None => {
                let _ = record.remove("LocalEDIV");
            }
        }
        match rand {
            Some(rand) => {
                record.insert("LocalRAND".into(), data_value(rand.to_le_bytes().to_vec()));
            }
            None => {
                let _ = record.remove("LocalRAND");
            }
        }
    } else {
        let _ = record.remove("LocalEDIV");
        let _ = record.remove("LocalRAND");
    }
    Ok(())
}

fn address_type_code(random: bool) -> u8 {
    if random {
        1
    } else {
        0
    }
}

/// Preserve the on-disk representation of `MITMProtection`: real dumps use an
/// integer, but a boolean is accepted and kept as a boolean.
fn set_mitm_protection(record: &mut Dictionary, mitm: bool) {
    let value = match record.get("MITMProtection") {
        Some(Value::Boolean(_)) => Value::Boolean(mitm),
        _ => Value::Integer(u8::from(mitm).into()),
    };
    record.insert("MITMProtection".into(), value);
}

fn update_le_record(
    record: &mut Dictionary,
    device: &BluetoothDevice,
    le: &LeKeys,
) -> Result<(), Box<dyn Error>> {
    let ltk = le.ltk.as_ref().ok_or("LE key set has no device LTK to write")?;
    let (key, enc_size, kind, ediv, rand) = ltk_encryption_fields(ltk)?;
    record.insert("LTK".into(), data_value(key));
    record.insert("LTKLength".into(), data_value(vec![enc_size]));
    if kind < 2 {
        match ediv {
            Some(ediv) => {
                record.insert("EDIV".into(), data_value(ediv.to_le_bytes().to_vec()));
            }
            None => {
                let _ = record.remove("EDIV");
            }
        }
        match rand {
            Some(rand) => {
                record.insert("RAND".into(), data_value(rand.to_le_bytes().to_vec()));
            }
            None => {
                let _ = record.remove("RAND");
            }
        }
    } else {
        // Secure Connections: no EDIV/RAND, exactly like the keychain form.
        let _ = record.remove("EDIV");
        let _ = record.remove("RAND");
    }
    if let Some(irk) = &le.irk {
        if le.irk_encoding.as_deref() != Some("windows") {
            return Err("Unsupported IRK encoding for macOS import; export from an updated source OS first".into());
        }
        let reversed = reverse_key(irk)?;
        record.insert("IRK".into(), data_value(hex::decode(reversed)?));
    }
    record.insert(
        "Address".into(),
        data_value(super::store::mac_bytes(&device.mac_address)?),
    );
    let random = address_type_or_error(le)? == "random";
    record.insert(
        "AddressType".into(),
        Value::Integer(address_type_code(random).into()),
    );
    record.insert(
        "OriginalAddressType".into(),
        Value::Integer(address_type_code(random).into()),
    );
    set_mitm_protection(record, kind & 1 != 0);
    if kind >= 2 {
        // Secure Connections has one shared key. Always mirror the current
        // device key into the local slot: a stale legacy LocalLTK would leave
        // the wrong type for bluetoothd's `securedConnection` predicate.
        write_local_encryption(record, ltk, kind)?;
    } else if let Some(peripheral) = &le.peripheral_ltk {
        let (_, _, peripheral_kind, _, _) = ltk_encryption_fields(peripheral)?;
        write_local_encryption(record, peripheral, peripheral_kind)?;
    }
    Ok(())
}

/// Atomically replace `path` with `bytes`: 0600 temp file in the same
/// directory, fsync, rename, then restore the original mode.
fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let directory = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    let permissions = fs::metadata(path).ok().map(|metadata| metadata.permissions());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0..100 {
        let temporary = directory.join(format!(
            ".bluevein-plist-{}-{nonce}-{attempt}.tmp",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = match options.open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(format!(
                    "Cannot create temporary file {}: {error}",
                    temporary.display()
                )
                .into())
            }
        };
        let result = (|| -> Result<(), Box<dyn Error>> {
            {
                let mut writer = BufWriter::new(&file);
                writer.write_all(bytes)?;
                writer.flush()?;
            }
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            if let Some(permissions) = permissions {
                let _ = fs::set_permissions(path, permissions);
            }
            // Directory fsync is best effort on macOS.
            if let Ok(directory_handle) = File::open(directory) {
                let _ = directory_handle.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        return result;
    }
    Err("No free temporary plist name".into())
}

fn write_plist_atomic(path: &Path, value: &Value) -> Result<(), Box<dyn Error>> {
    let mut bytes = Vec::new();
    value
        .to_writer_xml(&mut bytes)
        .map_err(|error| format!("Cannot serialize {}: {error}", path.display()))?;
    write_bytes_atomic(path, &bytes)
}

/// Read one device from an already parsed tree. `adapter_mac` restricts the
/// lookup to that adapter's section; `None` keeps the historical last-wins scan
/// across all adapters used by `read_device`.
fn read_device_from(
    root: &Dictionary,
    address: &str,
    adapter_mac: Option<&str>,
) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
    let address = normalize_mac(address);
    let mut device = BluetoothDevice {
        mac_address: address.clone(),
        name: None,
        pending_deletion: None,
        classic: None,
        le: None,
    };
    if let Some(link_keys) = root.get("LinkKeys").and_then(Value::as_dictionary) {
        match adapter_mac {
            Some(adapter) => {
                if let Some(adapter) = adapter_section(root, "LinkKeys", adapter) {
                    if let Some((_, record)) = find_entry(adapter, &address) {
                        if let Some(data) = record.as_data() {
                            device.classic = Some(classic_from_data(data)?);
                        }
                    }
                }
            }
            None => {
                for (_, adapter) in link_keys.iter() {
                    let Some(adapter) = adapter.as_dictionary() else {
                        continue;
                    };
                    if let Some((_, record)) = find_entry(adapter, &address) {
                        if let Some(data) = record.as_data() {
                            device.classic = Some(classic_from_data(data)?);
                        }
                    }
                }
            }
        }
    }
    if let Some(smp) = root
        .get("SMPDistributionKeys")
        .and_then(Value::as_dictionary)
    {
        match adapter_mac {
            Some(adapter) => {
                if let Some(adapter) = adapter_section(root, "SMPDistributionKeys", adapter) {
                    if let Some((_, record)) = find_entry(adapter, &address) {
                        if let Some(record) = record.as_dictionary() {
                            if let Some(le) = le_from_record(record)? {
                                device.le = Some(le);
                            }
                        }
                    }
                }
            }
            None => {
                for (_, adapter) in smp.iter() {
                    let Some(adapter) = adapter.as_dictionary() else {
                        continue;
                    };
                    if let Some((_, record)) = find_entry(adapter, &address) {
                        if let Some(record) = record.as_dictionary() {
                            if let Some(le) = le_from_record(record)? {
                                device.le = Some(le);
                            }
                        }
                    }
                }
            }
        }
    }
    if device.classic.is_none() && device.le.is_none() {
        return Ok(None);
    }
    Ok(Some(device))
}

impl KeyStore for PlistStore {
    fn storage_name(&self) -> &'static str {
        "bluetoothd preferences plist"
    }

    fn storage_kind(&self) -> StorageKind {
        StorageKind::Plist
    }

    fn projection(&self, device: &BluetoothDevice) -> BluetoothDevice {
        projection_for(StorageKind::Plist, device)
    }

    fn read_device(&self, address: &str) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
        let Some(value) = self.read_value()? else {
            return Ok(None);
        };
        let Some(root) = value.as_dictionary() else {
            return Err("bluetoothd preferences root is not a dictionary".into());
        };
        read_device_from(root, address, None)
    }

    fn read_device_for_adapter(
        &self,
        address: &str,
        adapter_mac: &str,
    ) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
        let Some(value) = self.read_value()? else {
            return Ok(None);
        };
        let Some(root) = value.as_dictionary() else {
            return Err("bluetoothd preferences root is not a dictionary".into());
        };
        read_device_from(root, address, Some(adapter_mac))
    }

    fn list_devices(
        &self,
        adapter_mac: &str,
    ) -> Result<Vec<BluetoothDevice>, Box<dyn Error>> {
        let Some(value) = self.read_value()? else {
            return Ok(Vec::new());
        };
        let Some(root) = value.as_dictionary() else {
            return Err("bluetoothd preferences root is not a dictionary".into());
        };
        let adapter = normalize_mac(adapter_mac);
        let mut addresses: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for section in ["LinkKeys", "SMPDistributionKeys"] {
            let Some(entries) = adapter_section(root, section, &adapter) else {
                continue;
            };
            for address in entries.keys() {
                let address = normalize_mac(address);
                if is_valid_mac_hex(&address.replace(':', "")) && seen.insert(address.clone()) {
                    addresses.push(address);
                }
            }
        }
        addresses.sort();
        let mut devices = Vec::new();
        for address in addresses {
            match read_device_from(root, &address, Some(&adapter))? {
                Some(device) if device.has_keys() => devices.push(device),
                Some(_) => log!(
                    "[BlueVein] Stored record for {} has no pairing keys; skipping",
                    address
                ),
                None => {}
            }
        }
        Ok(devices)
    }

    fn write_device(
        &mut self,
        adapter_mac: &str,
        device: &BluetoothDevice,
    ) -> Result<(), Box<dyn Error>> {
        let Some(mut value) = self.read_value()? else {
            return Err(format!(
                "{} does not exist; start Bluetooth once so bluetoothd creates it",
                self.path.display()
            )
            .into());
        };
        let root = value
            .as_dictionary_mut()
            .ok_or("bluetoothd preferences root is not a dictionary")?;
        let adapter = normalize_mac(adapter_mac);
        let address = normalize_mac(&device.mac_address);
        let mut wrote_classic = false;
        let mut wrote_le = false;

        if let Some(classic) = &device.classic {
            // The legacy plist stores link keys reversed relative to Windows.
            let reversed = link_key_to_store(&classic.link_key, true)?;
            let link_keys = section(root, "LinkKeys")?;
            let adapter_key =
                find_key(link_keys, &adapter).unwrap_or_else(|| plist_address(&adapter));
            let adapter_dict = entry(link_keys, adapter_key)?;
            let device_key =
                find_key(adapter_dict, &address).unwrap_or_else(|| plist_address(&address));
            adapter_dict.insert(device_key, data_value(hex::decode(reversed)?));
            wrote_classic = true;
        }

        if let Some(le) = &device.le {
            let smp = section(root, "SMPDistributionKeys")?;
            let adapter_key = find_key(smp, &adapter).unwrap_or_else(|| plist_address(&adapter));
            let adapter_dict = entry(smp, adapter_key)?;
            let device_key =
                find_key(adapter_dict, &address).unwrap_or_else(|| plist_address(&address));
            let record = entry(adapter_dict, device_key)?;
            update_le_record(record, device, le)?;
            wrote_le = true;
        }

        // Everything above only mutated the in-memory tree; one atomic write
        // publishes classic+LE together (and restores the file on failure).
        self.write_value(&value)?;
        if wrote_classic {
            log!(
                "[BlueVein] Updated classic plist record for {}",
                device.mac_address
            );
        }
        if wrote_le {
            log!(
                "[BlueVein] Updated LE plist record for {}",
                device.mac_address
            );
        }
        Ok(())
    }

    fn delete_device(
        &mut self,
        adapter_mac: &str,
        device_mac: &str,
    ) -> Result<(), Box<dyn Error>> {
        let Some(mut value) = self.read_value()? else {
            return Ok(());
        };
        let Some(root) = value.as_dictionary_mut() else {
            return Err("bluetoothd preferences root is not a dictionary".into());
        };
        let adapter = normalize_mac(adapter_mac);
        let address = normalize_mac(device_mac);
        let mut changed = false;
        for section in ["LinkKeys", "SMPDistributionKeys"] {
            let Some(section) = root.get_mut(section) else {
                continue;
            };
            let Some(section) = section.as_dictionary_mut() else {
                continue;
            };
            let Some(adapter_key) = find_key(section, &adapter) else {
                continue;
            };
            let Some(adapter_entry) = section.get_mut(&adapter_key) else {
                continue;
            };
            let Some(adapter_entry) = adapter_entry.as_dictionary_mut() else {
                continue;
            };
            if let Some(device_key) = find_key(adapter_entry, &address) {
                adapter_entry.remove(&device_key);
                changed = true;
            }
        }
        if changed {
            self.write_value(&value)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data16(hex_key: &str) -> Value {
        data_value(hex::decode(hex_key).unwrap())
    }

    /// Verbatim record from Hackintool issue #124, macOS Big Sur 11.0.1
    /// (adapter 48-d7-05-b3-b3-c6, device d1-02-38-a1-49-b0).
    fn big_sur_11_plist() -> Value {
        let mut record = Dictionary::new();
        record.insert("Address".into(), data16("d10238a149b0"));
        record.insert("AddressType".into(), Value::Integer(1u8.into()));
        record.insert("EDIV".into(), data16("9340"));
        record.insert("IRK".into(), data16("3517fab9576555b48a6ff48ff2d9c8d0"));
        record.insert("LTK".into(), data16("6cbfa93210944653eb978c503e0f7ae6"));
        record.insert("LTKLength".into(), data_value(vec![0x10]));
        record.insert("LocalEDIV".into(), data16("fb6d"));
        record.insert("LocalLTK".into(), data16("b9721c7823d484ed6bb60926175e322c"));
        record.insert("LocalLTKLength".into(), data_value(vec![0x10]));
        record.insert("LocalRAND".into(), data16("ffff00fc2d8f4877"));
        record.insert("MITMProtection".into(), Value::Integer(0u8.into()));
        record.insert("OriginalAddressType".into(), Value::Integer(1u8.into()));
        record.insert("RAND".into(), data16("56cdef6bb9ac1468"));

        let mut adapter = Dictionary::new();
        adapter.insert("d1-02-38-a1-49-b0".into(), Value::Dictionary(record));
        let mut smp = Dictionary::new();
        smp.insert("48-d7-05-b3-b3-c6".into(), Value::Dictionary(adapter));

        let mut root = Dictionary::new();
        root.insert("SMPDistributionKeys".into(), Value::Dictionary(smp));
        // Unrelated cloud-pairing keys that BlueVein must not touch.
        root.insert("SMPCloudLocalNonce".into(), data16("893442f0c567f77f4f76ff53e53b6cce"));
        Value::Dictionary(root)
    }

    /// Verbatim LinkKeys dump from Soorma07 issue #3 (Catalina, 10.15).
    fn catalina_link_keys_plist() -> Value {
        let mut adapter_one = Dictionary::new();
        adapter_one.insert(
            "28-11-a5-db-0d-b1".into(),
            data16("bde83de1c4067ee0e6a9ef89caf9f075"),
        );
        adapter_one.insert(
            "cc-98-8b-a7-a0-19".into(),
            data16("3e03f0f74a1570994bd7e1be255cc87f"),
        );
        adapter_one.insert(
            "f4-bf-80-0d-84-7f".into(),
            data16("5079503a79cd5d3e6ebc1c9805373f78"),
        );
        let mut adapter_two = Dictionary::new();
        adapter_two.insert(
            "4c-87-5d-2b-de-5f".into(),
            data16("8776b2212ec8096efb82f429ef59b32b"),
        );
        adapter_two.insert(
            "f4-bf-80-0d-84-7f".into(),
            data16("b53a09375cbe4c33601a4e42c8dcf938"),
        );
        let mut link_keys = Dictionary::new();
        link_keys.insert("38-f9-d3-45-ec-8f".into(), Value::Dictionary(adapter_one));
        link_keys.insert("38-f9-d3-d5-a7-df".into(), Value::Dictionary(adapter_two));

        let mut root = Dictionary::new();
        root.insert("LinkKeys".into(), Value::Dictionary(link_keys));
        root.insert("SMPCloudLocalNonce".into(), data16("e9ada2ae5c15cd4b4c645c23818f0857"));
        Value::Dictionary(root)
    }

    fn temp_store_from(value: Value) -> (PlistStore, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "bluevein-macos-plist-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("com.apple.bluetoothd.plist");
        value.to_file_xml(&path).unwrap();
        (PlistStore::with_path(path), root)
    }

    fn temp_store() -> (PlistStore, PathBuf) {
        temp_store_from(big_sur_11_plist())
    }

    #[test]
    fn big_sur_dump_parses_all_fields() {
        let (store, root) = temp_store();
        let device = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        assert!(device.classic.is_none());
        let le = device.le.unwrap();
        let ltk = le.ltk.unwrap();
        assert_eq!(ltk.key, "6CBFA93210944653EB978C503E0F7AE6");
        // EDIV 93 40 is little-endian -> 0x4093.
        assert_eq!(ltk.ediv, Some(0x4093));
        // RAND 56cd... is little-endian.
        assert_eq!(ltk.rand, Some(0x6814_ACB9_6BEF_CD56));
        assert_eq!(ltk.authenticated, Some(0));
        assert_eq!(ltk.enc_size, Some(16));
        let local = le.peripheral_ltk.unwrap();
        assert_eq!(local.key, "B9721C7823D484ED6BB60926175E322C");
        assert_eq!(local.ediv, Some(0x6DFB));
        assert_eq!(local.rand, Some(0x7748_8F2D_FC00_FFFF));
        assert_eq!(le.irk.as_deref(), Some("D0C8D9F28FF46F8AB4556557B9FA1735"));
        assert_eq!(le.irk_encoding.as_deref(), Some("windows"));
        assert_eq!(le.address_type.as_deref(), Some("random"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stored_devices_are_listed_per_adapter() {
        let (store, root) = temp_store();
        let devices = store
            .list_devices("48:D7:05:B3:B3:C6")
            .unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].mac_address, "D1:02:38:A1:49:B0");
        assert!(devices[0].le.is_some());
        assert!(store
            .list_devices("00:11:22:33:44:55")
            .unwrap()
            .is_empty());
        // Another adapter's section must not leak this device into a write.
        assert!(store
            .read_device_for_adapter("D1:02:38:A1:49:B0", "00:11:22:33:44:55")
            .unwrap()
            .is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn classic_link_keys_are_listed_with_their_own_adapter() {
        let (store, root) = temp_store_from(catalina_link_keys_plist());
        let one = store
            .list_devices("38:F9:D3:45:EC:8F")
            .unwrap();
        let two = store
            .list_devices("38:F9:D3:D5:A7:DF")
            .unwrap();
        assert_eq!(one.len(), 3);
        assert_eq!(two.len(), 2);
        let shared = one
            .iter()
            .find(|device| device.mac_address == "F4:BF:80:0D:84:7F")
            .unwrap();
        let other = two
            .iter()
            .find(|device| device.mac_address == "F4:BF:80:0D:84:7F")
            .unwrap();
        // The same device address has a different key per adapter; the
        // adapter-specific listing must return each section's own key.
        assert_ne!(shared.classic, other.classic);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn big_sur_dump_round_trips_without_losing_fields() {
        let original = big_sur_11_plist();
        let (mut store, root) = temp_store_from(original.clone());
        let device = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        store.write_device("48:D7:05:B3:B3:C6", &device).unwrap();
        let written = Value::from_file(&store.path).unwrap();
        assert_eq!(written, original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn catalina_link_key_dump_uses_the_reversed_order() {
        let (store, root) = temp_store_from(catalina_link_keys_plist());
        let device = store.read_device("CC:98:8B:A7:A0:19").unwrap().unwrap();
        assert_eq!(
            device.classic.as_ref().unwrap().link_key,
            "7FC85C25BEE1D74B9970154AF7F0033E"
        );
        assert_eq!(device.classic.as_ref().unwrap().key_type, 4);
        assert!(device.le.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn catalina_link_keys_round_trip_and_keep_other_adapters() {
        let original = catalina_link_keys_plist();
        let (mut store, root) = temp_store_from(original.clone());
        let device = store.read_device("CC:98:8B:A7:A0:19").unwrap().unwrap();
        store
            .write_device("38:F9:D3:45:EC:8F", &device)
            .unwrap();
        let written = Value::from_file(&store.path).unwrap();
        assert_eq!(written, original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mojave_ediv_and_irk_conversions_match_the_registry() {
        // BT-LinkkeySync issue #12 (Mojave): the Windows registry IRK
        // 76,d9,...,72 arrives in the plist reversed; EDIV 0x043b arrives as
        // the two bytes 3b 04.
        let mut record = Dictionary::new();
        record.insert("Address".into(), data16("e082ec5ce5a1"));
        record.insert("AddressType".into(), Value::Integer(1u8.into()));
        record.insert("EDIV".into(), data16("3b04"));
        record.insert("IRK".into(), data16("72f094f9a7599d40e7db3b2d05aad976"));
        record.insert("LTK".into(), data16("2c21a68162b33f16b510edac5a1209dc"));
        record.insert("LTKLength".into(), data_value(vec![0x10]));
        record.insert("MITMProtection".into(), Value::Integer(0u8.into()));
        record.insert("OriginalAddressType".into(), Value::Integer(1u8.into()));
        record.insert("RAND".into(), data16("95f81f05cbfa0b78"));
        let mut adapter = Dictionary::new();
        adapter.insert("e0-82-ec-5c-e5-a1".into(), Value::Dictionary(record));
        let mut smp = Dictionary::new();
        smp.insert("48-d7-05-c4-73-0a".into(), Value::Dictionary(adapter));
        let mut root = Dictionary::new();
        root.insert("SMPDistributionKeys".into(), Value::Dictionary(smp));

        let (store, root_dir) = temp_store_from(Value::Dictionary(root));
        let le = store.read_device("E0:82:EC:5C:E5:A1").unwrap().unwrap().le.unwrap();
        let ltk = le.ltk.unwrap();
        assert_eq!(ltk.ediv, Some(0x043B));
        assert_eq!(ltk.rand, Some(0x780B_FACB_051F_F895));
        assert_eq!(le.irk.as_deref(), Some("76D9AA052D3BDBE7409D59A7F994F072"));
        fs::remove_dir_all(root_dir).unwrap();
    }

    #[test]
    fn write_preserves_other_devices_adapters_and_unknown_fields() {
        let mut value = big_sur_11_plist();
        let root = value.as_dictionary_mut().unwrap();
        root.insert("CustomTopLevel".into(), Value::String("keep".into()));
        let smp = root
            .get_mut("SMPDistributionKeys")
            .and_then(Value::as_dictionary_mut)
            .unwrap();
        // A second adapter with an unrelated device and an unknown field.
        let mut other_record = Dictionary::new();
        other_record.insert("LTK".into(), data16("000102030405060708090a0b0c0d0e0f"));
        other_record.insert("LTKLength".into(), data_value(vec![0x10]));
        other_record.insert("Services".into(), Value::String("opaque".into()));
        let mut other_adapter = Dictionary::new();
        other_adapter.insert("11-22-33-44-55-66".into(), Value::Dictionary(other_record));
        smp.insert("aa-bb-cc-dd-ee-ff".into(), Value::Dictionary(other_adapter));
        let original = value.clone();

        let (mut store, root_dir) = temp_store_from(value);
        let mut device = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        device.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "AA".repeat(16);
        store.write_device("48:D7:05:B3:B3:C6", &device).unwrap();

        let written = Value::from_file(&store.path).unwrap();
        let written_root = written.as_dictionary().unwrap();
        assert_eq!(
            written_root.get("CustomTopLevel").and_then(Value::as_string),
            Some("keep")
        );
        let written_smp = written_root
            .get("SMPDistributionKeys")
            .and_then(Value::as_dictionary)
            .unwrap();
        let other = written_smp
            .get("aa-bb-cc-dd-ee-ff")
            .and_then(Value::as_dictionary)
            .unwrap()
            .get("11-22-33-44-55-66")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(other.get("Services").and_then(Value::as_string), Some("opaque"));
        // Everything except the rewritten LTK is unchanged.
        let original_smp = original
            .as_dictionary()
            .unwrap()
            .get("SMPDistributionKeys")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(
            written_smp.get("aa-bb-cc-dd-ee-ff"),
            original_smp.get("aa-bb-cc-dd-ee-ff")
        );
        fs::remove_dir_all(root_dir).unwrap();
    }

    #[test]
    fn secure_connections_write_drops_legacy_fields_and_loses_the_type() {
        let (mut store, root) = temp_store();
        let mut device = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        {
            let le = device.le.as_mut().unwrap();
            let ltk = le.ltk.as_mut().unwrap();
            ltk.authenticated = Some(3);
            ltk.ediv = Some(0);
            ltk.rand = Some(0);
            le.peripheral_ltk = None;
        }
        store.write_device("48:D7:05:B3:B3:C6", &device).unwrap();

        let value = Value::from_file(&store.path).unwrap();
        let record = value
            .as_dictionary()
            .and_then(|root| root.get("SMPDistributionKeys"))
            .and_then(Value::as_dictionary)
            .and_then(|smp| smp.get("48-d7-05-b3-b3-c6"))
            .and_then(Value::as_dictionary)
            .and_then(|adapter| adapter.get("d1-02-38-a1-49-b0"))
            .and_then(Value::as_dictionary)
            .unwrap();
        assert!(!record.contains_key("EDIV"));
        assert!(!record.contains_key("RAND"));
        assert!(!record.contains_key("LocalEDIV"));
        assert!(!record.contains_key("LocalRAND"));
        // Secure Connections mirrors the single key into the local slot.
        assert!(record.contains_key("LocalLTK"));
        assert_eq!(
            record.get("MITMProtection"),
            Some(&Value::Integer(1u8.into()))
        );
        // Documented limitation: the plist has no SC type, so reading it back
        // yields the legacy MITM bit only.
        let again = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        assert_eq!(
            again.le.unwrap().ltk.unwrap().authenticated,
            Some(1)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn invalid_le_data_leaves_the_file_unchanged() {
        let (mut store, root) = temp_store();
        let original = fs::read(&store.path).unwrap();
        let mut device = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        device.classic = Some(ClassicKeys {
            link_key: "11".repeat(16),
            key_type: 4,
            pin_length: 0,
        });
        // 15 bytes: rejected before anything is written.
        device.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "AA".repeat(15);
        let error = store
            .write_device("48:D7:05:B3:B3:C6", &device)
            .unwrap_err()
            .to_string();
        assert!(error.contains("expected 32"), "{error}");
        assert_eq!(fs::read(&store.path).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_write_restores_the_original_plist() {
        let (store, root) = temp_store();
        let original = fs::read(&store.path).unwrap();
        let value = Value::from_file(&store.path).unwrap();
        let error = apply_file_update(
            &store.path,
            &value,
            |_: &Path, _: &Value| -> Result<(), Box<dyn Error>> {
                Err("simulated write failure".into())
            },
            write_bytes_atomic,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("simulated write failure"), "{error}");
        assert!(error.contains("original plist was restored"), "{error}");
        assert_eq!(fs::read(&store.path).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_restore_reports_both_failures() {
        let (store, root) = temp_store();
        let value = Value::from_file(&store.path).unwrap();
        let error = apply_file_update(
            &store.path,
            &value,
            |_: &Path, _: &Value| -> Result<(), Box<dyn Error>> {
                Err("simulated write failure".into())
            },
            |_: &Path, _: &[u8]| -> Result<(), Box<dyn Error>> {
                Err("simulated restore failure".into())
            },
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("simulated write failure"), "{error}");
        assert!(error.contains("simulated restore failure"), "{error}");
        assert!(error.contains("Restoring the original plist also failed"), "{error}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_only_record_is_not_used_as_the_device_bond() {
        let mut record = Dictionary::new();
        record.insert("LocalLTK".into(), data16("000102030405060708090a0b0c0d0e0f"));
        record.insert("LocalLTKLength".into(), data_value(vec![0x10]));
        assert!(le_from_record(&record).unwrap().is_none());
    }

    #[test]
    fn secure_connections_write_replaces_a_stale_local_key_and_converges() {
        // The Big Sur dump has a legacy LocalLTK/LocalEDIV/LocalRAND. The
        // shared record now carries a Secure Connections key with the Linux
        // canonical EDIV=0/RAND=0.
        let (mut store, root) = temp_store();
        let mut desired = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        {
            let le = desired.le.as_mut().unwrap();
            let ltk = le.ltk.as_mut().unwrap();
            ltk.key = "AA".repeat(16);
            ltk.authenticated = Some(3);
            ltk.ediv = Some(0);
            ltk.rand = Some(0);
            // The stale peripheral record from the old pairing stays in the
            // merge result; the SC mirror must replace it.
        }
        store
            .write_device("48:D7:05:B3:B3:C6", &desired)
            .unwrap();

        let value = Value::from_file(&store.path).unwrap();
        let record = value
            .as_dictionary()
            .and_then(|root| root.get("SMPDistributionKeys"))
            .and_then(Value::as_dictionary)
            .and_then(|smp| smp.get("48-d7-05-b3-b3-c6"))
            .and_then(Value::as_dictionary)
            .and_then(|adapter| adapter.get("d1-02-38-a1-49-b0"))
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(
            record.get("LocalLTK").and_then(Value::as_data),
            Some(&[0xAAu8; 16][..])
        );
        assert!(!record.contains_key("LocalEDIV"));
        assert!(!record.contains_key("LocalRAND"));
        assert!(!record.contains_key("EDIV"));
        assert!(!record.contains_key("RAND"));

        let read = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        assert_eq!(
            store.projection(&read),
            store.projection(&desired),
            "read -> projection must converge after an SC write"
        );

        // A repeated identical write leaves the file byte-for-byte unchanged.
        let first = fs::read(&store.path).unwrap();
        store
            .write_device("48:D7:05:B3:B3:C6", &read)
            .unwrap();
        assert_eq!(fs::read(&store.path).unwrap(), first);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_link_key_conversion_matches_keychain_order() {
        let bytes = hex::decode("0F0E0D0C0B0A09080706050403020100").unwrap();
        let classic = classic_from_data(&bytes).unwrap();
        assert_eq!(classic.link_key, "000102030405060708090A0B0C0D0E0F");
        assert_eq!(classic.key_type, 4);
    }
}
