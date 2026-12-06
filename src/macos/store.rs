//! Shared macOS key-storage interface and byte-order conversions.
//!
//! `bluevein.json` always uses the Windows registry byte order for IRKs
//! (`irk_encoding = "windows"`). macOS stores IRKs — and, for the legacy
//! bluetoothd plist, classic link keys — in reverse order. All conversions
//! happen here, at the storage boundary, exactly like the Linux backend does
//! at its BlueZ boundary.

use crate::bluetooth::{
    normalize_mac, validate_bluetooth_key, BluetoothDevice, LeKeys, LeLongTermKey,
};
use crate::log;
use std::error::Error;

use super::keychain::KeychainStore;
use super::plist_store::PlistStore;

/// Which storage macOS uses for pairing keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    /// macOS 12 (Monterey) and newer keep the keys in the System keychain.
    Keychain,
    /// macOS 10.13-11 keep them in root's bluetoothd preferences plist.
    Plist,
}

/// Common interface for the two macOS key stores. Both implementations replace
/// keys of an already paired device and can create a missing Classic record
/// from keys imported from another OS; LE pairing creation is not performed.
pub trait KeyStore: Send {
    fn storage_name(&self) -> &'static str;

    /// Which storage this backend implements.
    fn storage_kind(&self) -> StorageKind;

    /// Read the Classic and LE keys for an identity address. `Ok(None)` means
    /// that this store has no record for the address.
    fn read_device(&self, address: &str) -> Result<Option<BluetoothDevice>, Box<dyn Error>>;

    /// Enumerate every device whose keys are stored for `adapter_mac`.
    ///
    /// Used for devices that are paired but not currently listed by
    /// `system_profiler` (switched off or out of range). Any unreadable record
    /// must fail the whole enumeration: the monitor treats the result as a
    /// complete bond snapshot, so a silently shortened list would publish a
    /// deletion marker for a live bond.
    fn list_devices(
        &self,
        adapter_mac: &str,
    ) -> Result<Vec<BluetoothDevice>, Box<dyn Error>>;

    /// Read a device and verify, when the store records it, that the Classic
    /// key material belongs to `adapter_mac` (keychain `LocalAddress`).
    /// Backends without an adapter-aware read keep the default.
    fn read_device_for_adapter(
        &self,
        address: &str,
        _adapter_mac: &str,
    ) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
        self.read_device(address)
    }

    /// Project a device onto the fields this store can observe. The default
    /// implementation matches the keychain; the legacy plist overrides it
    /// because it cannot store the Secure Connections LTK type.
    fn projection(&self, device: &BluetoothDevice) -> BluetoothDevice {
        projection(device)
    }

    /// Replace the keys of an existing bond. The implementation must preserve
    /// fields it does not understand instead of reconstructing the record.
    fn write_device(
        &mut self,
        adapter_mac: &str,
        device: &BluetoothDevice,
    ) -> Result<(), Box<dyn Error>>;

    /// Remove the stored keys of a bond, if present.
    fn delete_device(
        &mut self,
        adapter_mac: &str,
        device_mac: &str,
    ) -> Result<(), Box<dyn Error>>;
}

/// macOS 12.0 switched from the root bluetoothd plist to the System keychain.
pub fn storage_kind_for_version(version: (u32, u32)) -> Result<StorageKind, String> {
    if version >= (12, 0) {
        Ok(StorageKind::Keychain)
    } else if version >= (10, 13) {
        Ok(StorageKind::Plist)
    } else {
        Err(format!(
            "macOS {}.{} is not supported (bluevein requires macOS 10.13 or newer)",
            version.0, version.1
        ))
    }
}

/// Select the storage from `sw_vers -productVersion`.
pub fn select_store() -> Result<Box<dyn KeyStore>, Box<dyn Error>> {
    let version = super::system::product_version()?;
    let kind = storage_kind_for_version(version)?;
    let store: Box<dyn KeyStore> = match kind {
        StorageKind::Keychain => Box::new(KeychainStore::new()),
        StorageKind::Plist => Box::new(PlistStore::new()),
    };
    log!(
        "[BlueVein] macOS {}.{} key storage: {}",
        version.0,
        version.1,
        store.storage_name()
    );
    Ok(store)
}

/// Reverse a 16-byte key between the shared (Windows) order and the macOS
/// storage order.
pub fn reverse_key(key: &str) -> Result<String, Box<dyn Error>> {
    validate_bluetooth_key(key, "Bluetooth key")?;
    let mut bytes = hex::decode(key)?;
    bytes.reverse();
    Ok(hex::encode_upper(bytes))
}

/// Validate a shared key and normalize it to upper-case hex.
pub fn canonical_key(key: &str, name: &str) -> Result<String, Box<dyn Error>> {
    validate_bluetooth_key(key, name)?;
    Ok(key.to_ascii_uppercase())
}

/// Convert a link key from a store record to the shared representation.
/// Legacy plist link keys are stored reversed relative to Windows/BlueZ;
/// keychain link keys use the shared order directly.
pub fn link_key_from_store(key: &str, reversed_in_store: bool) -> Result<String, Box<dyn Error>> {
    if reversed_in_store {
        reverse_key(key)
    } else {
        canonical_key(key, "LinkKey")
    }
}

/// Convert a shared link key to the order a store expects.
pub fn link_key_to_store(key: &str, reversed_in_store: bool) -> Result<String, Box<dyn Error>> {
    link_key_from_store(key, reversed_in_store)
}

/// Decode an LTK hex string into its 16 bytes.
pub fn ltk_key_bytes(key: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    validate_bluetooth_key(key, "LTK")?;
    Ok(hex::decode(key)?)
}

/// Build the shared LTK model from the fields macOS stores.
pub fn ltk_from_store(
    key: &[u8],
    key_type: Option<u8>,
    enc_size: Option<u8>,
    ediv: Option<u16>,
    rand: Option<u64>,
) -> Result<LeLongTermKey, Box<dyn Error>> {
    if key.len() != 16 {
        return Err(format!(
            "macOS LTK has invalid length: expected 16 bytes, got {}",
            key.len()
        )
        .into());
    }
    let authenticated = key_type.unwrap_or(0);
    if authenticated > 3 {
        return Err(format!("Unsupported macOS LTK type {authenticated}").into());
    }
    let enc_size = enc_size.unwrap_or(16);
    if !(7..=16).contains(&enc_size) {
        return Err(format!("Unsupported macOS LTK size {enc_size}").into());
    }
    Ok(LeLongTermKey {
        key: hex::encode_upper(key),
        authenticated: Some(authenticated),
        enc_size: Some(enc_size),
        ediv,
        rand,
    })
}

/// Fields a macOS store keeps for one LTK.
pub type LtkFields = (Vec<u8>, u8, u8, Option<u16>, Option<u64>);

/// Split a shared LTK into the fields macOS stores, validating its metadata.
pub fn ltk_encryption_fields(ltk: &LeLongTermKey) -> Result<LtkFields, Box<dyn Error>> {
    let bytes = ltk_key_bytes(&ltk.key)?;
    let kind = ltk.authenticated_or_default();
    if kind > 3 {
        return Err(format!("Unsupported LTK type {kind}").into());
    }
    let size = ltk.enc_size.unwrap_or(16);
    if !(7..=16).contains(&size) {
        return Err(format!("Unsupported LTK size {size}").into());
    }
    Ok((bytes, size, kind, ltk.ediv, ltk.rand))
}

const LINK_KEY_TYPES: [&str; 9] = [
    "Combo",
    "Local",
    "Remote",
    "DebugCombo",
    "UnAuthenticated",
    "Authenticated",
    "ChangedCombo",
    "UnAuthComboP256",
    "AuthComboP256",
];

/// macOS stores the HCI link-key type as a name; this is the same code BlueZ
/// stores in `[LinkKey] Type`.
pub fn link_key_type_name(code: u8) -> &'static str {
    LINK_KEY_TYPES
        .get(code as usize)
        .copied()
        .unwrap_or("UnAuthenticated")
}

/// Map the keychain `LinkKeyType` string back to the BlueZ/HCI code.
/// Unknown strings fall back to the BlueVein default (4, UnAuthenticated).
pub fn link_key_type_code(name: &str) -> u8 {
    LINK_KEY_TYPES
        .iter()
        .position(|known| known.eq_ignore_ascii_case(name))
        .map(|index| index as u8)
        .unwrap_or(4)
}

/// Normalize a shared LE address type to the two values macOS can address.
pub fn normalized_address_type(value: Option<&str>) -> Option<&'static str> {
    match value {
        Some("public") => Some("public"),
        Some("random") | Some("static") => Some("random"),
        _ => None,
    }
}

/// The shared record must say which keychain account (or plist field) to use.
pub fn address_type_or_error(le: &LeKeys) -> Result<&'static str, Box<dyn Error>> {
    normalized_address_type(le.address_type.as_deref()).ok_or_else(|| {
        "LE address type is missing; cannot address the existing macOS storage item".into()
    })
}

/// Keychain LE account name: `Public AA:BB:...` or `Random AA:BB:...`.
pub fn le_account(prefix: &str, address: &str) -> String {
    format!("{prefix}{}", normalize_mac(address))
}

/// Traditional lower-case dash-separated address used inside the legacy plist.
pub fn plist_address(mac: &str) -> String {
    normalize_mac(mac).to_ascii_lowercase().replace(':', "-")
}

/// Identity address as six bytes in natural order, as stored in the plist.
pub fn mac_bytes(mac: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let digits = normalize_mac(mac).replace(':', "");
    if !crate::bluetooth::is_valid_mac_hex(&digits) {
        return Err(format!("Invalid Bluetooth address: {mac}").into());
    }
    Ok(hex::decode(digits)?)
}

/// True when an LTK is a Secure Connections key. macOS may omit the type (the
/// legacy plist has no place for it), so the absence of both EDIV and RAND is
/// also treated as the on-disk SC representation. A legacy key always carries
/// real EDIV/RAND values.
fn is_secure_connections(ltk: &crate::bluetooth::LeLongTermKey) -> bool {
    ltk.authenticated.unwrap_or(0) >= 2 || (ltk.ediv.is_none() && ltk.rand.is_none())
}

/// Secure Connections has no EDIV/RAND. On disk one store omits them and
/// another may keep zeros from the shared record; both mean the same key.
fn normalize_ltk_metadata(ltk: &mut crate::bluetooth::LeLongTermKey) {
    if is_secure_connections(ltk) {
        ltk.ediv = None;
        ltk.rand = None;
    }
}

/// Project a device onto the fields macOS can actually observe. Unsupported
/// cross-platform metadata must stay in EFI and must not trigger endless
/// rewrites, and key casing is not a meaningful difference.
pub fn projection(device: &BluetoothDevice) -> BluetoothDevice {
    let mut projected = device.clone();
    projected.name = None;
    projected.pending_deletion = None;
    if let Some(classic) = &mut projected.classic {
        classic.link_key.make_ascii_uppercase();
        // The keychain stores the type but the legacy plist does not; type and
        // PIN metadata stay authoritative in the shared file.
        classic.key_type = 4;
        classic.pin_length = 0;
    }
    if let Some(le) = &mut projected.le {
        le.irk_encoding = None;
        // The keychain stores CSRKs, but the shared record and the legacy
        // plist do not carry them in a verified byte order; they stay
        // informational and must not trigger a rewrite (see the module docs).
        le.csrk_local = None;
        le.csrk_remote = None;
        le.address_type = normalized_address_type(le.address_type.as_deref()).map(str::to_string);
        if let Some(ltk) = &mut le.ltk {
            ltk.key.make_ascii_uppercase();
            normalize_ltk_metadata(ltk);
            if is_secure_connections(ltk) {
                // Secure Connections has one shared key for both roles; the
                // store always mirrors it into the local slot, so any other
                // shared `peripheral_ltk` metadata is stale by definition.
                le.peripheral_ltk = None;
            } else if let Some(peripheral) = &mut le.peripheral_ltk {
                peripheral.key.make_ascii_uppercase();
                normalize_ltk_metadata(peripheral);
            }
        } else if let Some(peripheral) = &mut le.peripheral_ltk {
            peripheral.key.make_ascii_uppercase();
            normalize_ltk_metadata(peripheral);
        }
        if let Some(irk) = &mut le.irk {
            irk.make_ascii_uppercase();
        }
    }
    projected
}

/// Storage-aware projection used by `needs_update`.
pub fn projection_for(kind: StorageKind, device: &BluetoothDevice) -> BluetoothDevice {
    let mut projected = projection(device);
    if kind == StorageKind::Plist {
        if let Some(le) = &mut projected.le {
            for key in [&mut le.ltk, &mut le.peripheral_ltk].into_iter().flatten() {
                if key.ediv.is_none() && key.rand.is_none() {
                    // The legacy plist can only store the MITM bit; Secure
                    // Connections is inferred from missing EDIV/RAND. Its
                    // shared type (2/3) can never be read back, so it must
                    // not be compared literally.
                    key.authenticated = Some(2);
                }
            }
        }
    }
    projected
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bluetooth::{ClassicKeys, CsrkKey, PendingDeletion};

    #[test]
    fn storage_is_selected_by_macos_version() {
        assert_eq!(storage_kind_for_version((15, 7)), Ok(StorageKind::Keychain));
        assert_eq!(storage_kind_for_version((12, 0)), Ok(StorageKind::Keychain));
        assert_eq!(storage_kind_for_version((11, 7)), Ok(StorageKind::Plist));
        assert_eq!(storage_kind_for_version((10, 13)), Ok(StorageKind::Plist));
        assert!(storage_kind_for_version((10, 12)).is_err());
    }

    #[test]
    fn irk_reversal_round_trips() {
        let key = "00112233445566778899AABBCCDDEEFF";
        let reversed = reverse_key(key).unwrap();
        assert_eq!(reversed, "FFEEDDCCBBAA99887766554433221100");
        assert_eq!(reverse_key(&reversed).unwrap(), key);
    }

    #[test]
    fn link_keys_follow_each_stores_order() {
        let key = "00112233445566778899AABBCCDDEEFF";
        assert_eq!(link_key_from_store(key, false).unwrap(), key);
        assert_eq!(
            link_key_from_store(key, true).unwrap(),
            "FFEEDDCCBBAA99887766554433221100"
        );
        assert_eq!(
            link_key_to_store(key, true).unwrap(),
            "FFEEDDCCBBAA99887766554433221100"
        );
    }

    #[test]
    fn ltk_metadata_uses_little_endian_fields() {
        let ltk = ltk_from_store(
            &hex::decode("000102030405060708090A0B0C0D0E0F").unwrap(),
            Some(3),
            Some(16),
            Some(0xF920),
            Some(0x1234_5678_9ABC_DEF0),
        )
        .unwrap();
        assert_eq!(ltk.key, "000102030405060708090A0B0C0D0E0F");
        assert_eq!(ltk.authenticated, Some(3));
        assert_eq!(ltk.enc_size, Some(16));
        assert_eq!(ltk.ediv, Some(0xF920));
        assert_eq!(ltk.rand, Some(0x1234_5678_9ABC_DEF0));
        let (bytes, size, kind, ediv, rand) = ltk_encryption_fields(&ltk).unwrap();
        assert_eq!(bytes[0], 0x00);
        assert_eq!((size, kind, ediv, rand), (16, 3, Some(0xF920), Some(0x1234_5678_9ABC_DEF0)));
    }

    #[test]
    fn secure_connections_ediv_and_rand_are_normalized() {
        // A keychain SC key has no EDIV/RAND on disk; the shared record carries
        // the Linux/Windows canonical zeros. They describe the same bond.
        let keychain = BluetoothDevice {
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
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
                ..Default::default()
            }),
        };
        let mut shared = keychain.clone();
        let shared_ltk = shared.le.as_mut().unwrap().ltk.as_mut().unwrap();
        shared_ltk.ediv = Some(0);
        shared_ltk.rand = Some(0);
        assert_eq!(projection(&keychain), projection(&shared));

        // A legacy key keeps real EDIV/RAND: different values are differences.
        let mut legacy = keychain.clone();
        let legacy_ltk = legacy.le.as_mut().unwrap().ltk.as_mut().unwrap();
        legacy_ltk.authenticated = Some(0);
        legacy_ltk.ediv = Some(0xF920);
        legacy_ltk.rand = Some(0x1234_5678_9ABC_DEF0);
        let mut same = legacy.clone();
        assert_eq!(projection(&legacy), projection(&same));
        same.le.as_mut().unwrap().ltk.as_mut().unwrap().rand =
            Some(0x0FED_CBA9_8765_4321);
        assert_ne!(projection(&legacy), projection(&same));
        let mut other_ediv = legacy.clone();
        other_ediv.le.as_mut().unwrap().ltk.as_mut().unwrap().ediv = Some(0xF921);
        assert_ne!(projection(&legacy), projection(&other_ediv));
    }

    #[test]
    fn plist_projection_hides_the_unstored_secure_connections_type() {
        // Read back from the legacy plist: only the MITM bit survived.
        let plist_current = BluetoothDevice {
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            name: None,
            pending_deletion: None,
            classic: None,
            le: Some(LeKeys {
                ltk: Some(LeLongTermKey {
                    key: "AA".repeat(16),
                    authenticated: Some(1),
                    enc_size: Some(16),
                    ediv: None,
                    rand: None,
                }),
                peripheral_ltk: Some(LeLongTermKey {
                    key: "AA".repeat(16),
                    authenticated: Some(1),
                    enc_size: Some(16),
                    ediv: None,
                    rand: None,
                }),
                ..Default::default()
            }),
        };
        let mut shared = plist_current.clone();
        let shared_ltk = shared.le.as_mut().unwrap().ltk.as_mut().unwrap();
        shared_ltk.authenticated = Some(3);
        shared_ltk.ediv = Some(0);
        shared_ltk.rand = Some(0);
        let shared_peripheral = shared.le.as_mut().unwrap().peripheral_ltk.as_mut().unwrap();
        shared_peripheral.authenticated = Some(3);
        shared_peripheral.ediv = Some(0);
        shared_peripheral.rand = Some(0);

        // The keychain keeps the MITM distinction, the plist cannot.
        assert_ne!(projection(&plist_current), projection(&shared));
        assert_eq!(
            projection_for(StorageKind::Plist, &plist_current),
            projection_for(StorageKind::Plist, &shared)
        );
    }

    #[test]
    fn projection_ignores_unstored_metadata_and_key_case() {
        let mut local = BluetoothDevice {
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            name: Some("Local".into()),
            pending_deletion: None,
            classic: Some(ClassicKeys {
                link_key: "aa".repeat(16),
                key_type: 5,
                pin_length: 4,
            }),
            le: Some(LeKeys {
                ltk: Some(LeLongTermKey {
                    key: "bb".repeat(16),
                    authenticated: Some(2),
                    enc_size: Some(16),
                    ediv: Some(0),
                    rand: Some(0),
                }),
                peripheral_ltk: None,
                irk: Some("cc".repeat(16)),
                irk_encoding: Some("windows".into()),
                csrk_local: Some(CsrkKey::new("dd".repeat(16))),
                csrk_remote: None,
                address_type: Some("static".into()),
            }),
        };
        let mut shared = local.clone();
        shared.name = Some("Shared".into());
        shared.pending_deletion = Some(PendingDeletion {
            source: "windows".into(),
            classic_digest: None,
            ltk_digests: Vec::new(),
        });
        shared.classic.as_mut().unwrap().link_key = "AA".repeat(16);
        shared.classic.as_mut().unwrap().key_type = 4;
        shared.classic.as_mut().unwrap().pin_length = 0;
        shared.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "BB".repeat(16);
        shared.le.as_mut().unwrap().irk = Some("CC".repeat(16));
        shared.le.as_mut().unwrap().irk_encoding = None;
        shared.le.as_mut().unwrap().csrk_local = None;
        shared.le.as_mut().unwrap().address_type = Some("random".into());
        assert_eq!(projection(&local), projection(&shared));

        shared.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "EE".repeat(16);
        assert_ne!(projection(&local), projection(&shared));
        local.le.as_mut().unwrap().ltk.as_mut().unwrap().key = "EE".repeat(16);
        assert_eq!(projection(&local), projection(&shared));
    }
}
