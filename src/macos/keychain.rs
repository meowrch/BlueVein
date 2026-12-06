//! macOS 12+ System keychain storage.
//!
//! bluetoothd keeps one generic-password item per transport:
//! * Classic: service `MobileBluetooth`, account `AA:BB:CC:DD:EE:FF`,
//!   secret = plist `{LinkKey, LinkKeyType, LocalAddress}`.
//! * LE: service `BluetoothLE`, account `Public AA:...` / `Random AA:...`,
//!   secret = plist with `Remote Encryption` (the device LTK, used when the
//!   Mac is central), `Local Encryption` (the LTK the Mac handed to the
//!   device), `Remote IRK`, optionally `Local/Remote CSRK` and sign counters.
//!
//! The secret is read through `/usr/bin/security`, which prints XML directly
//! or lower-case hex when the bytes are not printable. Writing uses
//! delete + add because `-U` on an item owned by bluetoothd may merge the
//! access list with an interactive prompt:
//!
//! * `-A` makes the item readable by any application without a prompt. This
//!   is required for a headless root daemon; otherwise `security` fails with
//!   `errSecInteractionNotAllowed` (-25308).
//! * `-T /usr/sbin/bluetoothd` is added as well. With `-A` the trusted-application
//!   list is not consulted by `security` (the decryption ACL becomes
//!   app-list-free), but keeping the daemon named documents the intent and
//!   keeps it trusted if that precedence ever changes.
//!
//! Every write first snapshots the existing secret and label. The new secret
//! is merged into the old dictionary so keys BlueVein does not own
//! (`Derive LKLTK`, CSRK/counters, vendor fields, ...) survive. If `add`
//! fails, the previous secret is written back; if that rollback also fails,
//! the error contains both `security` outputs. A device with both transports
//! is written as one transaction: when the second item fails, the first one
//! is restored from its snapshot.
//!
//! Reading an item created by bluetoothd may still require interactive
//! approval from a root daemon (`security` prints `User interaction is not
//! allowed. Device may be locked.`). That case is reported as a distinct
//! error, see `classify_failure`; offline System.keychain decryption is not
//! implemented.

use crate::bluetooth::{
    is_valid_mac_hex, normalize_mac, BluetoothDevice, ClassicKeys, CsrkKey, LeKeys,
};
use crate::log;
use plist::{Dictionary, Value};
use std::collections::HashSet;
use std::error::Error;
use std::io::Cursor;

use super::store::{
    address_type_or_error, le_account, link_key_from_store, link_key_to_store,
    link_key_type_code, link_key_type_name, ltk_encryption_fields, ltk_from_store, reverse_key,
    KeyStore, StorageKind,
};
use super::system;

const SECURITY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub const SECURITY: &str = "/usr/bin/security";
pub const BLUETOOTHD: &str = "/usr/sbin/bluetoothd";
pub const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";
pub const CLASSIC_SERVICE: &str = "MobileBluetooth";
pub const LE_SERVICE: &str = "BluetoothLE";

/// Nested dictionaries whose known fields belong to BlueVein.
const ENCRYPTION_DICTIONARIES: [&str; 2] = ["Remote Encryption", "Local Encryption"];

/// Raw result of one `security` invocation. Kept independent of
/// `std::process::ExitStatus` so tests can inspect and fake it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    fn succeeded(&self) -> bool {
        self.code == Some(0)
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

/// Why a `security find-generic-password` invocation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureKind {
    /// `errSecItemNotFound` (exit code 44): a normal "no such bond here".
    NotFound,
    /// `errSecInteractionNotAllowed` (-25308): the item ACL wants a GUI.
    InteractionNotAllowed,
    Other,
}

/// All keychain subprocess calls go through this trait. Production uses
/// [`SecurityCli`]; tests substitute an in-memory store, so `cargo test`
/// never runs `security`.
pub(crate) trait KeychainBackend: Send {
    /// Secret bytes of an existing item, or `None` when it does not exist.
    fn read_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, Box<dyn Error>>;
    /// Existing item label, best effort (not part of the secret).
    fn read_label(&self, service: &str, account: &str) -> Option<String>;
    /// Accounts of all generic-password items for `service`. Attributes are
    /// public, so enumerating items does not read secrets or trigger item ACLs.
    fn list_accounts(&self, service: &str) -> Result<Vec<String>, Box<dyn Error>>;
    fn delete_item(&self, service: &str, account: &str) -> Result<(), Box<dyn Error>>;
    fn add_item(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
        label: Option<&str>,
    ) -> Result<(), Box<dyn Error>>;
}

/// `/usr/bin/security` implementation of [`KeychainBackend`].
struct SecurityCli;

impl SecurityCli {
    fn run(&self, arguments: &[String]) -> Result<CommandOutput, Box<dyn Error>> {
        // A keychain ACL prompt must not hang a headless run: reuse the
        // deadline-aware helper used by system_profiler/diskutil.
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let output = system::run_with_timeout(SECURITY, &arguments, SECURITY_TIMEOUT)?;
        Ok(CommandOutput {
            code: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

impl KeychainBackend for SecurityCli {
    fn read_secret(&self, service: &str, account: &str) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let output = self.run(&find_arguments(service, account, true))?;
        interpret_find_output(&output, service, account)
    }

    fn read_label(&self, service: &str, account: &str) -> Option<String> {
        // Attributes are not encrypted and do not trigger the item ACL.
        let output = self.run(&find_arguments(service, account, false)).ok()?;
        if !output.succeeded() {
            return None;
        }
        parse_label(std::str::from_utf8(&output.stdout).ok()?)
    }

    fn list_accounts(&self, service: &str) -> Result<Vec<String>, Box<dyn Error>> {
        // `dump-keychain` prints attributes only (no `-d`), so this enumerates
        // items without decrypting their secrets.
        let output = self.run(&[
            "dump-keychain".to_string(),
            SYSTEM_KEYCHAIN.to_string(),
        ])?;
        if !output.succeeded() {
            return Err(format!(
                "security dump-keychain failed: {}",
                output.stderr_text()
            )
            .into());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_dump_keychain_accounts(&text, service))
    }

    fn delete_item(&self, service: &str, account: &str) -> Result<(), Box<dyn Error>> {
        let output = self.run(&delete_arguments(service, account))?;
        if output.succeeded() || classify_failure(&output) == FailureKind::NotFound {
            return Ok(());
        }
        Err(format!(
            "Cannot delete {service} keychain item for {account}: {}",
            output.stderr_text()
        )
        .into())
    }

    fn add_item(
        &self,
        service: &str,
        account: &str,
        secret: &[u8],
        label: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        let secret = std::str::from_utf8(secret).map_err(|_| {
            format!("Cannot write {service} keychain item for {account}: secret is not XML text")
        })?;
        let output = self.run(&add_arguments(service, account, secret, label))?;
        if output.succeeded() {
            return Ok(());
        }
        Err(format!(
            "security add-generic-password failed for {service}/{account}: {}",
            output.stderr_text()
        )
        .into())
    }
}

fn find_arguments(service: &str, account: &str, with_secret: bool) -> Vec<String> {
    let mut arguments = vec![
        "find-generic-password".to_string(),
        "-a".to_string(),
        account.to_string(),
        "-s".to_string(),
        service.to_string(),
    ];
    if with_secret {
        arguments.push("-w".to_string());
    }
    arguments.push(SYSTEM_KEYCHAIN.to_string());
    arguments
}

fn delete_arguments(service: &str, account: &str) -> Vec<String> {
    vec![
        "delete-generic-password".to_string(),
        "-a".to_string(),
        account.to_string(),
        "-s".to_string(),
        service.to_string(),
        SYSTEM_KEYCHAIN.to_string(),
    ]
}

fn add_arguments(service: &str, account: &str, secret: &str, label: Option<&str>) -> Vec<String> {
    let mut arguments = vec![
        "add-generic-password".to_string(),
        // A headless daemon cannot answer an ACL prompt; see the module docs.
        "-A".to_string(),
        "-T".to_string(),
        BLUETOOTHD.to_string(),
        "-a".to_string(),
        account.to_string(),
        "-s".to_string(),
        service.to_string(),
    ];
    if let Some(label) = label {
        // The LE label is the device UUID; dropping it breaks keychain
        // enumeration used by cloud pairing.
        arguments.push("-l".to_string());
        arguments.push(label.to_string());
    }
    arguments.push("-w".to_string());
    arguments.push(secret.to_string());
    arguments.push(SYSTEM_KEYCHAIN.to_string());
    arguments
}

fn classify_failure(output: &CommandOutput) -> FailureKind {
    if output.code == Some(44) {
        return FailureKind::NotFound;
    }
    let text = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if text.contains("could not be found") || text.contains("item not found") {
        FailureKind::NotFound
    } else if text.contains("-25308")
        || text.contains("errsecinteractionnotallowed")
        || text.contains("interaction is not allowed")
    {
        FailureKind::InteractionNotAllowed
    } else {
        FailureKind::Other
    }
}

fn interaction_error(service: &str, account: &str, output: &CommandOutput) -> Box<dyn Error> {
    format!(
        "Cannot read {service} keychain item for {account}: the System keychain ACL requires \
         interactive approval (errSecInteractionNotAllowed -25308: {}). Run BlueVein once from a \
         logged-in session and choose \"Always Allow\" for {SECURITY} in Keychain Access, or \
         export the secret from the item's \"Show password\" dialog.",
        output.stderr_text()
    )
    .into()
}

/// Interpret `security find-generic-password -w`.
///
/// Two `security` implementations exist: the legacy file-keychain tool exits
/// with the OSStatus (44 = `errSecItemNotFound`) and prints nothing on
/// stdout; the SecItem-based tool prints "The specified item could not be
/// found" on stderr but still exits 0. Both forms must mean "no item".
fn interpret_find_output(
    output: &CommandOutput,
    service: &str,
    account: &str,
) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
    let failure = classify_failure(output);
    if output.stdout.is_empty() {
        return match failure {
            FailureKind::NotFound => Ok(None),
            FailureKind::InteractionNotAllowed => Err(interaction_error(service, account, output)),
            FailureKind::Other => {
                let detail = output.stderr_text();
                Err(format!(
                    "Cannot read {service} keychain item for {account}: {}",
                    if detail.is_empty() {
                        "security returned no data"
                    } else {
                        &detail
                    }
                )
                .into())
            }
        };
    }
    if !output.succeeded() {
        return match failure {
            FailureKind::NotFound => Ok(None),
            FailureKind::InteractionNotAllowed => Err(interaction_error(service, account, output)),
            FailureKind::Other => Err(format!(
                "Cannot read {service} keychain item for {account}: {}",
                output.stderr_text()
            )
            .into()),
        };
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| {
        format!("Cannot read {service} keychain item for {account}: secret is not UTF-8 text")
    })?;
    match decode_secret_output(text) {
        Ok(secret) => Ok(Some(secret)),
        Err(error) => {
            Err(format!("Cannot read {service} keychain item for {account}: {error}").into())
        }
    }
}

/// `security ... -w` prints the plain secret when every byte is printable and
/// lower-case hex otherwise. bluetoothd's XML secrets contain newlines, so
/// they normally arrive as hex; accept both forms.
pub(crate) fn decode_secret_output(text: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("Empty keychain secret".into());
    }
    if trimmed.starts_with("<?xml")
        || trimmed.starts_with("<plist")
        || trimmed.starts_with("bplist")
    {
        return Ok(trimmed.as_bytes().to_vec());
    }
    if trimmed.len().is_multiple_of(2) && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex::decode(trimmed)
            .map_err(|error| format!("Cannot decode keychain secret hex: {error}").into());
    }
    Err("Unrecognized keychain secret: expected an XML plist or hex-encoded plist data".into())
}

pub(crate) fn parse_secret_bytes(bytes: &[u8]) -> Result<Value, Box<dyn Error>> {
    Value::from_reader(Cursor::new(bytes))
        .map_err(|error| format!("Cannot parse keychain secret plist: {error}").into())
}

fn parse_label(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        // Legacy file-keychain output: `"labl"<blob>="MobileBluetooth"`.
        if let Some(rest) = trimmed.strip_prefix("\"labl\"") {
            let start = rest.find("=\"")? + 2;
            let tail = &rest[start..];
            let end = tail.rfind('"')?;
            if end > 0 {
                return Some(tail[..end].to_string());
            }
            continue;
        }
        // SecItem-based output: `labl       : <label>`.
        if let Some((key, value)) = trimmed.split_once(':') {
            if key.trim() == "labl" {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// `security dump-keychain` lists one `genp` block per item. Collect the
/// `acct` values of one service so their device addresses can be enumerated.
pub(crate) fn parse_dump_keychain_accounts(text: &str, service: &str) -> Vec<String> {
    let mut accounts = Vec::new();
    let mut current_service: Option<String> = None;
    let mut current_account: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("class:") || trimmed.starts_with("keychain:") {
            flush_keychain_account(
                &current_service,
                &mut current_account,
                service,
                &mut accounts,
            );
            current_service = None;
            continue;
        }
        if let Some(value) = keychain_attribute(trimmed, "svce") {
            current_service = Some(value);
        } else if let Some(value) = keychain_attribute(trimmed, "acct") {
            current_account = Some(value);
        }
    }
    flush_keychain_account(&current_service, &mut current_account, service, &mut accounts);
    accounts
}

fn flush_keychain_account(
    service_value: &Option<String>,
    account: &mut Option<String>,
    service: &str,
    accounts: &mut Vec<String>,
) {
    if service_value.as_deref() == Some(service) {
        if let Some(account) = account.take() {
            accounts.push(account);
        }
    } else {
        account.take();
    }
}

/// Both `"acct"<blob>="value"` (file keychain dump) and `acct : value`
/// (SecItem-style output) are accepted.
fn keychain_attribute(line: &str, name: &str) -> Option<String> {
    let prefix = format!("\"{name}\"");
    if let Some(rest) = line.strip_prefix(&prefix) {
        let value = rest.split_once('=')?.1.trim();
        let value = value.strip_prefix('"')?;
        let end = value.rfind('"')?;
        return (end > 0).then(|| value[..end].to_string());
    }
    let (key, value) = line.split_once(':')?;
    if key.trim() == name {
        let value = value.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

/// Device address encoded in a keychain account: the MAC itself for
/// `MobileBluetooth`, `Public <MAC>` / `Random <MAC>` for `BluetoothLE`.
fn device_address_from_account(service: &str, account: &str) -> Option<String> {
    let raw = if service == CLASSIC_SERVICE {
        account
    } else {
        let (prefix, rest) = account.split_once(' ')?;
        if !prefix.eq_ignore_ascii_case("public") && !prefix.eq_ignore_ascii_case("random") {
            return None;
        }
        rest.trim()
    };
    let address = normalize_mac(raw);
    is_valid_mac_hex(&address.replace(':', "")).then_some(address)
}

/// Merge the fields BlueVein generates into the secret that is already in the
/// keychain. Unknown top-level keys and unknown nested fields are preserved;
/// EDIV/RAND are removed when the new record is Secure Connections (they must
/// not be resurrected from a legacy pairing).
fn merge_secret(previous: &Value, generated: &Value) -> Value {
    let (Some(previous), Some(generated)) =
        (previous.as_dictionary(), generated.as_dictionary())
    else {
        return generated.clone();
    };
    let mut merged = previous.clone();
    for (key, value) in generated.iter() {
        let combined = match (
            merged.get(key).and_then(Value::as_dictionary),
            value.as_dictionary(),
        ) {
            (Some(old_nested), Some(new_nested)) => {
                let mut nested = old_nested.clone();
                for (nested_key, nested_value) in new_nested.iter() {
                    nested.insert(nested_key.clone(), nested_value.clone());
                }
                if ENCRYPTION_DICTIONARIES.contains(&key.as_str()) {
                    // Fields BlueVein generates are authoritative: a Secure
                    // Connections record must not resurrect a legacy type or
                    // legacy EDIV/RAND from the previous secret.
                    for field in [
                        "Encrypted Diversifier",
                        "Random Number",
                        "Long-term Key Type",
                    ] {
                        if !new_nested.contains_key(field) {
                            nested.remove(field);
                        }
                    }
                }
                Some(Value::Dictionary(nested))
            }
            _ => None,
        };
        merged.insert(key.clone(), combined.unwrap_or_else(|| value.clone()));
    }
    Value::Dictionary(merged)
}

fn serialize_secret(secret: &Value) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut xml = Vec::new();
    secret
        .to_writer_xml(&mut xml)
        .map_err(|error| format!("Cannot serialize keychain secret: {error}"))?;
    Ok(xml)
}

/// Existing item captured before a write, used both for merging and rollback.
#[derive(Debug, Clone)]
struct SavedItem {
    secret: Vec<u8>,
    label: Option<String>,
}

/// System.keychain-backed store used on macOS 12+.
pub struct KeychainStore {
    backend: Box<dyn KeychainBackend>,
}

impl KeychainStore {
    pub fn new() -> Self {
        Self {
            backend: Box::new(SecurityCli),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_backend(backend: Box<dyn KeychainBackend>) -> Self {
        Self { backend }
    }

    fn read_value(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Value>, Box<dyn Error>> {
        let Some(secret) = self.backend.read_secret(service, account)? else {
            return Ok(None);
        };
        match parse_secret_bytes(&secret) {
            Ok(value) => Ok(Some(value)),
            Err(error) => {
                Err(format!("Cannot parse {service} keychain secret for {account}: {error}").into())
            }
        }
    }

    fn snapshot(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SavedItem>, Box<dyn Error>> {
        let Some(secret) = self.backend.read_secret(service, account)? else {
            return Ok(None);
        };
        Ok(Some(SavedItem {
            secret,
            label: self.backend.read_label(service, account),
        }))
    }

    /// Delete + add one item. On a failed add the previous secret is restored;
    /// both failure texts are returned if the restore fails too.
    ///
    /// `label_override` is used when creating an LE item for the experimental
    /// selftest: bluetoothd identifies LE items by the UUID label, while the
    /// regular sync path only preserves a label that already exists.
    fn replace_item(
        &self,
        service: &str,
        account: &str,
        generated: &Value,
        previous: Option<&SavedItem>,
        label_override: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        let merged = match previous {
            Some(saved) => match parse_secret_bytes(&saved.secret) {
                Ok(old) => merge_secret(&old, generated),
                Err(error) => {
                    return Err(format!(
                        "Cannot merge {service} keychain item for {account}: the existing secret \
                         is not a plist ({error}); refusing to overwrite it and lose unknown keys \
                         (delete the item manually to reset it)"
                    )
                    .into());
                }
            },
            None => generated.clone(),
        };
        let xml = serialize_secret(&merged)?;
        let label = label_override
            .map(str::to_string)
            .or_else(|| previous.and_then(|saved| saved.label.clone()));
        self.backend
            .delete_item(service, account)
            .map_err(|error| format!("Cannot replace {service} keychain item for {account}: {error}"))?;
        match self.backend.add_item(service, account, &xml, label.as_deref()) {
            Ok(()) => Ok(()),
            Err(write_error) => match previous {
                Some(saved) => {
                    match self
                        .backend
                        .add_item(service, account, &saved.secret, saved.label.as_deref())
                    {
                        Ok(()) => Err(format!(
                            "Cannot write {service} keychain item for {account}: {write_error}. \
                             The previous secret was restored"
                        )
                        .into()),
                        Err(restore_error) => Err(format!(
                            "Cannot write {service} keychain item for {account}: {write_error}. \
                             Restoring the previous secret also failed: {restore_error}. The item \
                             is missing; re-pair the device or restore it from a backup"
                        )
                        .into()),
                    }
                }
                None => Err(format!(
                    "Cannot write {service} keychain item for {account}: {write_error}. The item \
                     did not exist before, so there was nothing to restore"
                )
                .into()),
            },
        }
    }

    /// Put an item back after a later transport failed.
    fn restore_item(
        &self,
        service: &str,
        account: &str,
        previous: Option<&SavedItem>,
    ) -> Result<(), Box<dyn Error>> {
        self.backend
            .delete_item(service, account)
            .map_err(|error| format!("cannot delete the partial {service} item: {error}"))?;
        if let Some(saved) = previous {
            self.backend
                .add_item(service, account, &saved.secret, saved.label.as_deref())
                .map_err(|error| format!("cannot restore the {service} item: {error}"))?;
        }
        Ok(())
    }

    /// Read one device, optionally verifying that its Classic `LocalAddress`
    /// matches the adapter BlueVein is synchronizing.
    fn read_device_inner(
        &self,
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
        if let Some(secret) = self.read_value(CLASSIC_SERVICE, &address)? {
            device.classic = Some(classic_from_secret_for_adapter(&secret, adapter_mac)?);
        }
        for (prefix, address_type) in [("Public ", "public"), ("Random ", "random")] {
            let account = le_account(prefix, &address);
            if let Some(secret) = self.read_value(LE_SERVICE, &account)? {
                if let Some(le) = le_from_secret(&secret, address_type)? {
                    if device.le.is_some() {
                        log!(
                            "[BlueVein] Multiple LE keychain accounts exist for {}; keeping the first",
                            address
                        );
                    } else {
                        device.le = Some(le);
                    }
                }
            }
        }
        if device.classic.is_none() && device.le.is_none() {
            return Ok(None);
        }
        Ok(Some(device))
    }

    /// Create or replace an LE item with an explicit label (the device UUID).
    /// Used only by the experimental `bluevein selftest --le-import-test`:
    /// bluetoothd's LE enumeration relies on the UUID label, and the regular
    /// `write_device` path deliberately cannot invent a label for a new item.
    pub(crate) fn write_le_with_label(
        &mut self,
        device: &BluetoothDevice,
        label: &str,
    ) -> Result<(), Box<dyn Error>> {
        let address = normalize_mac(&device.mac_address);
        let le = device
            .le
            .as_ref()
            .ok_or("LE key set is missing; cannot write a BluetoothLE item")?;
        let address_type = address_type_or_error(le)?;
        let prefix = if address_type == "public" {
            "Public "
        } else {
            "Random "
        };
        let account = le_account(prefix, &address);
        let generated = le_secret(le)?;
        let previous = self.snapshot(LE_SERVICE, &account)?;
        self.replace_item(
            LE_SERVICE,
            &account,
            &generated,
            previous.as_ref(),
            Some(label),
        )
    }
}

impl Default for KeychainStore {
    fn default() -> Self {
        Self::new()
    }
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

fn data<'a>(dictionary: &'a Dictionary, key: &str) -> Option<&'a [u8]> {
    dictionary.get(key).and_then(Value::as_data)
}

fn string<'a>(dictionary: &'a Dictionary, key: &str) -> Option<&'a str> {
    dictionary.get(key).and_then(Value::as_string)
}

fn ltk_from_encryption(
    dictionary: &Dictionary,
) -> Result<crate::bluetooth::LeLongTermKey, Box<dyn Error>> {
    let key = data(dictionary, "Long-term Key").ok_or("LTK record has no Long-term Key data")?;
    let key_type = first_byte(data(dictionary, "Long-term Key Type"), "Long-term Key Type")?;
    let enc_size = first_byte(data(dictionary, "Long-term Key Length"), "Long-term Key Length")?;
    let ediv = le_u16(data(dictionary, "Encrypted Diversifier"), "Encrypted Diversifier")?;
    let rand = le_u64(data(dictionary, "Random Number"), "Random Number")?;
    ltk_from_store(key, key_type, enc_size, ediv, rand)
}

fn csrk_from(
    key: Option<&[u8]>,
    counter: Option<&[u8]>,
) -> Result<Option<CsrkKey>, Box<dyn Error>> {
    let Some(key) = key else {
        return Ok(None);
    };
    if key.len() != 16 {
        return Err(format!("CSRK has invalid length: expected 16 bytes, got {}", key.len()).into());
    }
    // No public dump pins down the counter byte order; macOS and BlueZ both
    // keep the CSRK bytes as they arrive, and 4-byte counters are read as LE
    // like EDIV/RAND. Counters are informational for BlueVein anyway.
    let counter = match counter {
        None => 0,
        Some(bytes) if bytes.len() == 4 => {
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
        }
        Some(_) => return Err("CSRK sign counter has invalid length (expected 4 bytes)".into()),
    };
    Ok(Some(CsrkKey {
        key: hex::encode_upper(key),
        counter,
        authenticated: false,
    }))
}

#[cfg(test)]
fn classic_from_secret(value: &Value) -> Result<ClassicKeys, Box<dyn Error>> {
    classic_from_secret_for_adapter(value, None)
}

/// Parse a classic keychain secret. When `adapter_mac` is known, its
/// `LocalAddress` must match: bluetoothd ignores a link key that belongs to a
/// different adapter, so such an item cannot be imported as a working bond.
fn classic_from_secret_for_adapter(
    value: &Value,
    adapter_mac: Option<&str>,
) -> Result<ClassicKeys, Box<dyn Error>> {
    let dictionary = value
        .as_dictionary()
        .ok_or("Classic keychain secret is not a dictionary")?;
    let link = string(dictionary, "LinkKey")
        .ok_or("Classic keychain secret has no LinkKey string")?;
    let link_key = link
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_uppercase();
    let link_key = link_key_from_store(&link_key, false)?;
    let key_type = string(dictionary, "LinkKeyType")
        .map(link_key_type_code)
        .unwrap_or(4);
    if let Some(local_address) = string(dictionary, "LocalAddress") {
        // bluetoothd checks this against the current adapter address: a key
        // for another Mac must not be imported silently.
        if !is_valid_mac_hex(&normalize_mac(local_address).replace(':', "")) {
            return Err(format!(
                "Classic keychain secret has an invalid LocalAddress: {local_address}"
            )
            .into());
        }
        if let Some(adapter) = adapter_mac {
            let adapter = normalize_mac(adapter);
            let local = normalize_mac(local_address);
            if local != adapter {
                return Err(format!(
                    "Classic keychain item was created for adapter {local} (LocalAddress), but the current Bluetooth adapter is {adapter}; bluetoothd ignores link keys for a different local adapter, so this bond cannot be imported (pair the device again on this Mac)"
                )
                .into());
            }
        }
    }
    Ok(ClassicKeys {
        link_key,
        key_type,
        pin_length: 0,
    })
}

fn le_from_secret(
    value: &Value,
    address_type: &str,
) -> Result<Option<LeKeys>, Box<dyn Error>> {
    let dictionary = value
        .as_dictionary()
        .ok_or("LE keychain secret is not a dictionary")?;
    // A host-only key (`Local Encryption` without `Remote Encryption`) is not
    // the device LTK and must not be imported as one.
    let Some(remote) = dictionary.get("Remote Encryption").and_then(Value::as_dictionary) else {
        return Ok(None);
    };
    let remote_type_present = data(remote, "Long-term Key Type").is_some();
    let remote_ltk = ltk_from_encryption(remote)?;
    let local_ltk = dictionary
        .get("Local Encryption")
        .and_then(Value::as_dictionary)
        .map(ltk_from_encryption)
        .transpose()?;
    // Real Secure Connections dumps omit `Long-term Key Type` under
    // `Remote Encryption`; the type is still recorded under `Local Encryption`.
    let effective_type = if remote_type_present {
        remote_ltk.authenticated.unwrap_or(0)
    } else {
        local_ltk
            .as_ref()
            .and_then(|ltk| ltk.authenticated)
            .or(remote_ltk.authenticated)
            .unwrap_or(0)
    };
    let mut ltk = remote_ltk;
    ltk.authenticated = Some(effective_type);
    let mut le = LeKeys {
        ltk: Some(ltk.clone()),
        irk_encoding: Some("windows".into()),
        address_type: Some(address_type.into()),
        ..Default::default()
    };
    match local_ltk {
        Some(mut local) => {
            if local.authenticated.is_none() {
                local.authenticated = Some(effective_type);
            }
            le.peripheral_ltk = Some(local);
        }
        None if matches!(effective_type, 2 | 3) => {
            // Secure Connections uses one key for both roles.
            le.peripheral_ltk = Some(ltk);
        }
        None => {}
    }
    if let Some(irk) = data(dictionary, "Remote IRK") {
        if irk.len() != 16 {
            return Err(format!(
                "Remote IRK has invalid length: expected 16 bytes, got {}",
                irk.len()
            )
            .into());
        }
        let mut reversed = irk.to_vec();
        reversed.reverse();
        le.irk = Some(hex::encode_upper(reversed));
    }
    le.csrk_local = csrk_from(
        data(dictionary, "Local CSRK"),
        data(dictionary, "Local Sign Counter"),
    )?;
    le.csrk_remote = csrk_from(
        data(dictionary, "Remote CSRK"),
        data(dictionary, "Remote Sign Counter"),
    )?;
    Ok(Some(le))
}

fn data_value(bytes: Vec<u8>) -> Value {
    Value::Data(bytes)
}

/// One LTK in the form bluetoothd writes it. `include_type` is false for a
/// Secure Connections remote key: real dumps keep the type only under
/// `Local Encryption` and omit EDIV/RAND entirely.
fn encryption_fields(
    ltk: &crate::bluetooth::LeLongTermKey,
    include_type: bool,
) -> Result<Dictionary, Box<dyn Error>> {
    let (key, enc_size, kind, ediv, rand) = ltk_encryption_fields(ltk)?;
    let mut dictionary = Dictionary::new();
    dictionary.insert("Long-term Key".into(), data_value(key));
    dictionary.insert(
        "Long-term Key Length".into(),
        data_value(vec![enc_size]),
    );
    if include_type {
        dictionary.insert("Long-term Key Type".into(), data_value(vec![kind]));
    }
    // Secure Connections uses no EDIV/RAND; stale legacy values are never
    // written or merged over them (see `merge_secret`).
    if kind < 2 {
        if let Some(ediv) = ediv {
            dictionary.insert(
                "Encrypted Diversifier".into(),
                data_value(ediv.to_le_bytes().to_vec()),
            );
        }
        if let Some(rand) = rand {
            dictionary.insert(
                "Random Number".into(),
                data_value(rand.to_le_bytes().to_vec()),
            );
        }
    }
    Ok(dictionary)
}

fn classic_secret(
    classic: &ClassicKeys,
    adapter_mac: &str,
) -> Result<Value, Box<dyn Error>> {
    let adapter = normalize_mac(adapter_mac);
    if !is_valid_mac_hex(&adapter.replace(':', "")) {
        return Err(format!("Invalid Bluetooth adapter address: {adapter_mac}").into());
    }
    let link_key = link_key_to_store(&classic.link_key, false)?;
    if classic.key_type > 8 {
        return Err(format!(
            "Unsupported classic link-key type {}: expected an HCI code 0-8",
            classic.key_type
        )
        .into());
    }
    let dashed = link_key
        .as_bytes()
        .chunks(2)
        .map(|chunk| String::from_utf8_lossy(chunk).to_string())
        .collect::<Vec<_>>()
        .join("-");
    let mut dictionary = Dictionary::new();
    dictionary.insert("LinkKey".into(), Value::String(dashed));
    dictionary.insert(
        "LinkKeyType".into(),
        Value::String(link_key_type_name(classic.key_type).into()),
    );
    dictionary.insert("LocalAddress".into(), Value::String(adapter));
    Ok(Value::Dictionary(dictionary))
}

fn le_secret(le: &LeKeys) -> Result<Value, Box<dyn Error>> {
    let ltk = le.ltk.as_ref().ok_or("LE key set has no device LTK to write")?;
    let (_, _, kind, _, _) = ltk_encryption_fields(ltk)?;
    let mut dictionary = Dictionary::new();
    dictionary.insert(
        "Remote Encryption".into(),
        Value::Dictionary(encryption_fields(ltk, kind < 2)?),
    );
    if kind >= 2 {
        // Secure Connections uses one key for both roles and bluetoothd's
        // `securedConnection` predicate reads the local type. Always refresh
        // the local slot from the device key: an older legacy local key would
        // otherwise keep the wrong type and key material.
        dictionary.insert(
            "Local Encryption".into(),
            Value::Dictionary(encryption_fields(ltk, true)?),
        );
    } else if let Some(peripheral) = &le.peripheral_ltk {
        // Legacy pairing keeps a separate host-side key when the Mac is the
        // peripheral; it is written only when the shared record carries one.
        let _ = ltk_encryption_fields(peripheral)?;
        dictionary.insert(
            "Local Encryption".into(),
            Value::Dictionary(encryption_fields(peripheral, true)?),
        );
    }
    if let Some(irk) = &le.irk {
        if le.irk_encoding.as_deref() != Some("windows") {
            return Err("Unsupported IRK encoding for macOS import; export from an updated source OS first".into());
        }
        let reversed = reverse_key(irk)?;
        dictionary.insert("Remote IRK".into(), data_value(hex::decode(reversed)?));
    }
    if let Some(csrk) = &le.csrk_local {
        dictionary.insert(
            "Local CSRK".into(),
            data_value(hex::decode(csrk.key.to_ascii_uppercase())?),
        );
        dictionary.insert(
            "Local Sign Counter".into(),
            data_value(csrk.counter.to_le_bytes().to_vec()),
        );
    }
    if let Some(csrk) = &le.csrk_remote {
        dictionary.insert(
            "Remote CSRK".into(),
            data_value(hex::decode(csrk.key.to_ascii_uppercase())?),
        );
        dictionary.insert(
            "Remote Sign Counter".into(),
            data_value(csrk.counter.to_le_bytes().to_vec()),
        );
    }
    Ok(Value::Dictionary(dictionary))
}

impl KeyStore for KeychainStore {
    fn storage_name(&self) -> &'static str {
        "System keychain"
    }

    fn storage_kind(&self) -> StorageKind {
        StorageKind::Keychain
    }

    fn read_device(&self, address: &str) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
        self.read_device_inner(address, None)
    }

    fn read_device_for_adapter(
        &self,
        address: &str,
        adapter_mac: &str,
    ) -> Result<Option<BluetoothDevice>, Box<dyn Error>> {
        self.read_device_inner(address, Some(adapter_mac))
    }

    fn list_devices(
        &self,
        adapter_mac: &str,
    ) -> Result<Vec<BluetoothDevice>, Box<dyn Error>> {
        let mut addresses: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for service in [CLASSIC_SERVICE, LE_SERVICE] {
            let accounts = self
                .backend
                .list_accounts(service)
                .map_err(|error| format!("Cannot list {service} keychain items: {error}"))?;
            for account in accounts {
                match device_address_from_account(service, &account) {
                    Some(address) if seen.insert(address.clone()) => addresses.push(address),
                    Some(_) => {}
                    None => log!(
                        "[BlueVein] Ignoring a {service} keychain account that is not a device address: {}",
                        account
                    ),
                }
            }
        }
        addresses.sort();
        let mut devices = Vec::new();
        for address in addresses {
            match self.read_device_for_adapter(&address, adapter_mac) {
                Ok(Some(device)) if device.has_keys() => devices.push(device),
                Ok(Some(_)) => log!(
                    "[BlueVein] Stored record for {} has no pairing keys; skipping",
                    address
                ),
                Ok(None) => {}
                Err(error) => {
                    return Err(format!(
                        "Cannot read the stored pairing keys of {} on adapter {}: {}",
                        address,
                        normalize_mac(adapter_mac),
                        error
                    )
                    .into())
                }
            }
        }
        Ok(devices)
    }

    fn write_device(
        &mut self,
        adapter_mac: &str,
        device: &BluetoothDevice,
    ) -> Result<(), Box<dyn Error>> {
        let address = normalize_mac(&device.mac_address);
        // Build every secret and snapshot every existing item before touching
        // the keychain, so a later failure cannot leave a half-updated bond.
        let mut planned: Vec<(&'static str, String, Value, Option<SavedItem>)> = Vec::new();
        if let Some(classic) = &device.classic {
            let account = address.clone();
            let generated = classic_secret(classic, adapter_mac)?;
            let previous = self.snapshot(CLASSIC_SERVICE, &account)?;
            planned.push((CLASSIC_SERVICE, account, generated, previous));
        }
        if let Some(le) = &device.le {
            let address_type = address_type_or_error(le)?;
            let prefix = if address_type == "public" {
                "Public "
            } else {
                "Random "
            };
            let account = le_account(prefix, &address);
            let generated = le_secret(le)?;
            let previous = self.snapshot(LE_SERVICE, &account)?;
            planned.push((LE_SERVICE, account, generated, previous));
        }

        let mut updated: Vec<(&'static str, String, Option<SavedItem>)> = Vec::new();
        for (service, account, generated, previous) in &planned {
            match self.replace_item(service, account, generated, previous.as_ref(), None) {
                Ok(()) => {
                    log!(
                        "[BlueVein] Updated {service} keychain item for {address}"
                    );
                    updated.push((service, account.clone(), previous.clone()));
                }
                Err(error) => {
                    let mut message =
                        format!("Cannot update {service} keys for {address}: {error}");
                    if updated.is_empty() {
                        message.push_str(". No other keychain item was changed");
                    } else {
                        let mut rollback_failures = Vec::new();
                        for (done_service, done_account, done_previous) in updated.iter().rev() {
                            if let Err(rollback_error) = self.restore_item(
                                done_service,
                                done_account,
                                done_previous.as_ref(),
                            ) {
                                rollback_failures.push(format!(
                                    "{done_service}/{done_account}: {rollback_error}"
                                ));
                            }
                        }
                        if rollback_failures.is_empty() {
                            message.push_str(
                                ". The previously written keychain item(s) were restored",
                            );
                        } else {
                            message.push_str(&format!(
                                ". Rolling back the previously written keychain item(s) failed: \
                                 {}. The stored keys may be incomplete; re-pair the device or \
                                 restore a backup",
                                rollback_failures.join("; ")
                            ));
                        }
                    }
                    return Err(message.into());
                }
            }
        }
        Ok(())
    }

    fn delete_device(
        &mut self,
        _adapter_mac: &str,
        device_mac: &str,
    ) -> Result<(), Box<dyn Error>> {
        let address = normalize_mac(device_mac);
        self.backend.delete_item(CLASSIC_SERVICE, &address)?;
        for prefix in ["Public ", "Random "] {
            self.backend
                .delete_item(LE_SERVICE, &le_account(prefix, &address))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    // Verbatim `security find-generic-password -s MobileBluetooth -w` output
    // from the calepin dual-boot guide (macOS Ventura, Magic Keyboard).
    const CLASSIC_SECRET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>LinkKey</key>
	<string>BE-D3-24-C4-1B-6E-62-DD-3D-F9-C3-4E-42-60-8A-2E</string>
	<key>LinkKeyType</key>
	<string>Authenticated</string>
	<key>LocalAddress</key>
	<string>F0:18:98:3E:E7:A8</string>
</dict>
</plist>
"#;

    // Verbatim dump from Hackintool issue #174 (macOS Monterey, Logitech K380):
    // a legacy pairing with EDIV/RAND and the IRK.
    const LE_SECRET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Remote Encryption</key>
	<dict>
		<key>Encrypted Diversifier</key>
		<data>
		IPk=
		</data>
		<key>Long-term Key</key>
		<data>
		+F9oXIsO1odNsJcvlFhUWw==
		</data>
		<key>Long-term Key Length</key>
		<data>
		EA==
		</data>
		<key>Long-term Key Type</key>
		<data>
		AA==
		</data>
		<key>Random Number</key>
		<data>
		hf1FxV7GTfo=
		</data>
	</dict>
	<key>Remote IRK</key>
	<data>
	BT/c/3qN/VSG4Ad7DHNwVQ==
	</data>
</dict>
</plist>
"#;

    // Verbatim dump from calepin (macOS Ventura, MX Master 3): Secure
    // Connections has no EDIV/RAND and no remote type; the type is only in
    // `Local Encryption`.
    const LE_SC_SECRET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Local Encryption</key>
	<dict>
		<key>Long-term Key</key>
		<data>
		ke/BOpl1khoz1kVqE4RtHQ==
		</data>
		<key>Long-term Key Length</key>
		<data>
		EA==
		</data>
		<key>Long-term Key Type</key>
		<data>
		Aw==
		</data>
	</dict>
	<key>Remote Encryption</key>
	<dict>
		<key>Long-term Key</key>
		<data>
		ke/BOpl1khoz1kVqE4RtHQ==
		</data>
		<key>Long-term Key Length</key>
		<data>
		EA==
		</data>
	</dict>
	<key>Remote IRK</key>
	<data>
	Yyy4W8H2JqinJBCtrin7hw==
	</data>
</dict>
</plist>
"#;

    fn parse(text: &str) -> Value {
        parse_secret_bytes(&decode_secret_output(text).unwrap()).unwrap()
    }

    #[derive(Debug, Clone)]
    struct AddCall {
        secret: Vec<u8>,
        label: Option<String>,
    }

    #[derive(Default)]
    struct FakeInner {
        secrets: Mutex<HashMap<(String, String), Vec<u8>>>,
        labels: Mutex<HashMap<(String, String), String>>,
        fail_add: Mutex<HashMap<(String, String), u32>>,
        adds: Mutex<Vec<AddCall>>,
        deletes: Mutex<Vec<(String, String)>>,
    }

    #[derive(Clone, Default)]
    struct FakeBackend {
        inner: Arc<FakeInner>,
    }

    fn key(service: &str, account: &str) -> (String, String) {
        (service.to_string(), account.to_string())
    }

    impl FakeBackend {
        fn seed(&self, service: &str, account: &str, secret: &str) {
            self.inner.secrets.lock().unwrap().insert(
                key(service, account),
                decode_secret_output(secret).unwrap(),
            );
        }

        fn seed_label(&self, service: &str, account: &str, label: &str) {
            self.inner
                .labels
                .lock()
                .unwrap()
                .insert(key(service, account), label.to_string());
        }

        fn fail_add_times(&self, service: &str, account: &str, times: u32) {
            self.inner
                .fail_add
                .lock()
                .unwrap()
                .insert(key(service, account), times);
        }

        fn stored(&self, service: &str, account: &str) -> Option<Vec<u8>> {
            self.inner
                .secrets
                .lock()
                .unwrap()
                .get(&key(service, account))
                .cloned()
        }

        fn adds(&self) -> Vec<AddCall> {
            self.inner.adds.lock().unwrap().clone()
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

        fn read_label(&self, service: &str, account: &str) -> Option<String> {
            self.inner
                .labels
                .lock()
                .unwrap()
                .get(&key(service, account))
                .cloned()
        }

        fn list_accounts(&self, service: &str) -> Result<Vec<String>, Box<dyn Error>> {
            let mut accounts: Vec<String> = self
                .inner
                .secrets
                .lock()
                .unwrap()
                .keys()
                .filter(|(stored_service, _)| stored_service == service)
                .map(|(_, account)| account.clone())
                .collect();
            accounts.sort();
            Ok(accounts)
        }

        fn delete_item(&self, service: &str, account: &str) -> Result<(), Box<dyn Error>> {
            self.inner
                .deletes
                .lock()
                .unwrap()
                .push(key(service, account));
            self.inner
                .secrets
                .lock()
                .unwrap()
                .remove(&key(service, account));
            Ok(())
        }

        fn add_item(
            &self,
            service: &str,
            account: &str,
            secret: &[u8],
            label: Option<&str>,
        ) -> Result<(), Box<dyn Error>> {
            self.inner.adds.lock().unwrap().push(AddCall {
                secret: secret.to_vec(),
                label: label.map(str::to_string),
            });
            let key = key(service, account);
            let mut remaining = self.inner.fail_add.lock().unwrap();
            if let Some(left) = remaining.get_mut(&key) {
                if *left > 0 {
                    *left -= 1;
                    return Err(format!("simulated add-generic-password failure for {account}").into());
                }
            }
            drop(remaining);
            self.inner
                .secrets
                .lock()
                .unwrap()
                .insert(key, secret.to_vec());
            Ok(())
        }
    }

    fn store(fake: &FakeBackend) -> KeychainStore {
        KeychainStore::with_backend(Box::new(fake.clone()))
    }

    fn device_with(classic: Option<ClassicKeys>, le: Option<LeKeys>) -> BluetoothDevice {
        BluetoothDevice {
            mac_address: "D1:02:38:A1:49:B0".into(),
            name: None,
            pending_deletion: None,
            classic,
            le,
        }
    }

    fn sc_ltk(key: &str) -> crate::bluetooth::LeLongTermKey {
        crate::bluetooth::LeLongTermKey {
            key: key.into(),
            authenticated: Some(3),
            enc_size: Some(16),
            ediv: Some(0),
            rand: Some(0),
        }
    }

    #[test]
    fn classic_item_is_parsed_into_shared_order() {
        let secret = parse(CLASSIC_SECRET);
        let classic = classic_from_secret(&secret).unwrap();
        assert_eq!(classic.link_key, "BED324C41B6E62DD3DF9C34E42608A2E");
        assert_eq!(classic.key_type, 5);
        assert_eq!(classic.pin_length, 0);
    }

    #[test]
    fn le_item_keeps_ltk_bytes_and_reverses_irk() {
        let secret = parse(LE_SECRET);
        let le = le_from_secret(&secret, "random").unwrap().unwrap();
        let ltk = le.ltk.unwrap();
        assert_eq!(ltk.key, "F85F685C8B0ED6874DB0972F9458545B");
        assert_eq!(ltk.authenticated, Some(0));
        assert_eq!(ltk.enc_size, Some(16));
        assert_eq!(ltk.ediv, Some(0xF920));
        assert_eq!(ltk.rand, Some(0xFA4D_C65E_C545_FD85));
        assert_eq!(le.irk.as_deref(), Some("5570730C7B07E08654FD8D7AFFDC3F05"));
        assert_eq!(le.irk_encoding.as_deref(), Some("windows"));
        assert_eq!(le.address_type.as_deref(), Some("random"));
        assert!(le.peripheral_ltk.is_none());
    }

    #[test]
    fn secure_connections_dump_uses_local_type_and_mirrors_the_key() {
        let secret = parse(LE_SC_SECRET);
        let le = le_from_secret(&secret, "random").unwrap().unwrap();
        let ltk = le.ltk.unwrap();
        assert_eq!(ltk.key, "91EFC13A9975921A33D6456A13846D1D");
        assert_eq!(ltk.authenticated, Some(3));
        assert_eq!(ltk.ediv, None);
        assert_eq!(ltk.rand, None);
        assert_eq!(le.irk.as_deref(), Some("87FB29AEAD1024A7A826F6C15BB82C63"));
        let local = le.peripheral_ltk.unwrap();
        assert_eq!(local.key, ltk.key);
        assert_eq!(local.authenticated, Some(3));
    }

    #[test]
    fn local_only_element_is_not_imported_as_device_ltk() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Local Encryption</key>
    <dict>
        <key>Long-term Key</key>
        <data>+F9oXIsO1odNsJcvlFhUWw==</data>
        <key>Long-term Key Length</key>
        <data>EA==</data>
        <key>Long-term Key Type</key>
        <data>Aw==</data>
    </dict>
</dict>
</plist>
"#;
        let secret = parse(xml);
        assert!(le_from_secret(&secret, "public").unwrap().is_none());
    }

    #[test]
    fn secret_output_accepts_xml_hex_and_rejects_garbage() {
        let xml = decode_secret_output(LE_SECRET).unwrap();
        assert_eq!(decode_secret_output(&hex::encode(&xml)).unwrap(), xml);
        assert_eq!(
            decode_secret_output(&hex::encode_upper(&xml)).unwrap(),
            xml
        );
        assert!(decode_secret_output("not a plist and not hex!").is_err());
        assert!(decode_secret_output("   ").is_err());
    }

    #[test]
    fn read_failures_are_classified() {
        let not_found = CommandOutput {
            code: Some(44),
            stdout: Vec::new(),
            stderr: b"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."
                .to_vec(),
        };
        assert_eq!(classify_failure(&not_found), FailureKind::NotFound);
        let text_not_found = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"The specified item could not be found in the keychain.".to_vec(),
        };
        assert_eq!(classify_failure(&text_not_found), FailureKind::NotFound);
        let acl = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"User interaction is not allowed. Device may be locked.".to_vec(),
        };
        assert_eq!(
            classify_failure(&acl),
            FailureKind::InteractionNotAllowed
        );
        let acl_code = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"security: SecKeychainItemCopyContent: -25308".to_vec(),
        };
        assert_eq!(
            classify_failure(&acl_code),
            FailureKind::InteractionNotAllowed
        );
        let other = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"disk full".to_vec(),
        };
        assert_eq!(classify_failure(&other), FailureKind::Other);
    }

    #[test]
    fn find_output_handles_both_security_implementations() {
        // Legacy file-keychain tool: OSStatus is the exit code.
        let legacy = CommandOutput {
            code: Some(44),
            stdout: Vec::new(),
            stderr: b"security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain."
                .to_vec(),
        };
        assert!(interpret_find_output(&legacy, LE_SERVICE, "Random AA:BB:CC:DD:EE:FF")
            .unwrap()
            .is_none());
        // SecItem-based tool: not found is printed but the exit code stays 0.
        let secitem = CommandOutput {
            code: Some(0),
            stdout: Vec::new(),
            stderr: b"The specified item could not be found in the keychain.\n".to_vec(),
        };
        assert!(
            interpret_find_output(&secitem, LE_SERVICE, "Random AA:BB:CC:DD:EE:FF")
                .unwrap()
                .is_none()
        );
        let acl = CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"User interaction is not allowed. Device may be locked.".to_vec(),
        };
        let error = interpret_find_output(&acl, LE_SERVICE, "Random AA:BB:CC:DD:EE:FF")
            .unwrap_err()
            .to_string();
        assert!(error.contains("errSecInteractionNotAllowed"), "{error}");
        let xml = decode_secret_output(LE_SECRET).unwrap();
        let found = CommandOutput {
            code: Some(0),
            stdout: format!("{}\n", hex::encode(&xml)).into_bytes(),
            stderr: Vec::new(),
        };
        assert_eq!(
            interpret_find_output(&found, LE_SERVICE, "Random AA:BB:CC:DD:EE:FF")
                .unwrap()
                .unwrap(),
            xml
        );
    }

    #[test]
    fn label_is_parsed_from_both_security_output_formats() {
        let legacy = "keychain: \"/Library/Keychains/System.keychain\"\n\
                      attributes:\n\
                      \x20   \"labl\"<blob>=\"B6E1A0A4-0000-4000-8000-000000000001\"\n\
                      \x20   \"acct\"<blob>=\"Random D1:02:38:A1:49:B0\"\n";
        assert_eq!(
            parse_label(legacy).as_deref(),
            Some("B6E1A0A4-0000-4000-8000-000000000001")
        );
        let secitem = "svce       : BluetoothLE\n\
                       labl       : B6E1A0A4-0000-4000-8000-000000000001\n\
                       acct       : Random D1:02:38:A1:49:B0\n\
                       ====\n";
        assert_eq!(
            parse_label(secitem).as_deref(),
            Some("B6E1A0A4-0000-4000-8000-000000000001")
        );
        assert!(parse_label("acct       : x\n").is_none());
    }

    #[test]
    fn write_arguments_allow_any_application_and_trust_bluetoothd() {
        let arguments = add_arguments("BluetoothLE", "Random D1:02:38:A1:49:B0", "<plist/>", Some("B6E1-..."));
        assert!(arguments.contains(&"-A".to_string()));
        assert!(arguments
            .windows(2)
            .any(|pair| pair[0] == "-T" && pair[1] == BLUETOOTHD));
        assert!(arguments
            .windows(2)
            .any(|pair| pair[0] == "-l" && pair[1] == "B6E1-..."));
        assert!(arguments.contains(&SYSTEM_KEYCHAIN.to_string()));
        let find = find_arguments("MobileBluetooth", "D1:02:38:A1:49:B0", true);
        assert!(find.contains(&"-w".to_string()));
    }

    #[test]
    fn an_le_item_can_be_created_with_the_uuid_label() {
        let fake = FakeBackend::default();
        let mut store = store(&fake);
        let device = device_with(
            None,
            Some(LeKeys {
                ltk: Some(sc_ltk(&"AA".repeat(16))),
                irk: Some("BB".repeat(16)),
                irk_encoding: Some("windows".into()),
                address_type: Some("public".into()),
                ..Default::default()
            }),
        );
        store
            .write_le_with_label(&device, "B6E1A0A4-0000-4000-8000-000000000001")
            .unwrap();
        let calls = fake.adds();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].label.as_deref(),
            Some("B6E1A0A4-0000-4000-8000-000000000001")
        );
        assert!(fake
            .stored(LE_SERVICE, "Public D1:02:38:A1:49:B0")
            .is_some());
    }

    #[test]
    fn a_secret_is_passed_as_one_argv_element_and_never_shell_expanded() {
        // `security` is spawned directly (no /bin/sh), so quotes, `$`, backticks
        // and semicolons inside the plist secret must stay literal.
        let secret = "<?xml version=\"1.0\"?><plist><string>a'b$c`d;e</string></plist>";
        let arguments = add_arguments("MobileBluetooth", "02:00:00:00:00:01", secret, None);
        assert_eq!(
            arguments
                .iter()
                .filter(|argument| argument.as_str() == secret)
                .count(),
            1,
            "the secret must be a single argv element: {arguments:?}"
        );
        assert!(arguments
            .windows(2)
            .any(|pair| pair[0] == "-w" && pair[1] == secret));
        assert!(
            !arguments
                .iter()
                .any(|argument| argument == "/bin/sh" || argument == "-c"),
            "security must run without a shell: {arguments:?}"
        );
    }

    #[test]
    fn read_device_reads_the_random_le_account() {
        let fake = FakeBackend::default();
        fake.seed(LE_SERVICE, "Random D1:02:38:A1:49:B0", LE_SECRET);
        let device = store(&fake)
            .read_device("D1:02:38:A1:49:B0")
            .unwrap()
            .unwrap();
        assert!(device.classic.is_none());
        let le = device.le.unwrap();
        assert_eq!(le.address_type.as_deref(), Some("random"));
        assert_eq!(
            le.ltk.unwrap().key,
            "F85F685C8B0ED6874DB0972F9458545B"
        );
    }

    #[test]
    fn read_device_returns_none_when_no_item_exists() {
        let fake = FakeBackend::default();
        assert!(store(&fake).read_device("D1:02:38:A1:49:B0").unwrap().is_none());
    }

    #[test]
    fn write_merges_unknown_keys_preserves_label_and_omits_sc_ediv() {
        let fake = FakeBackend::default();
        let account = "Random D1:02:38:A1:49:B0";
        let old = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Remote Encryption</key>
    <dict>
        <key>Long-term Key</key>
        <data>+F9oXIsO1odNsJcvlFhUWw==</data>
        <key>Long-term Key Length</key>
        <data>EA==</data>
        <key>Long-term Key Type</key>
        <data>AA==</data>
        <key>Encrypted Diversifier</key>
        <data>IPk=</data>
        <key>Random Number</key>
        <data>hf1FxV7GTfo=</data>
    </dict>
    <key>Remote IRK</key>
    <data>BT/c/3qN/VSG4Ad7DHNwVQ==</data>
    <key>Derive LKLTK</key>
    <data>AQ==</data>
    <key>Local CSRK</key>
    <data>AAECAwQFBgcICQoLDA0ODw==</data>
    <key>Remote Sign Counter</key>
    <data>AQAAAA==</data>
    <key>Vendor Private</key>
    <string>keep me</string>
    <key>Local Encryption</key>
    <dict>
        <key>Vendor Nested</key>
        <string>nested</string>
    </dict>
</dict>
</plist>
"#;
        fake.seed(LE_SERVICE, account, old);
        fake.seed_label(LE_SERVICE, account, "B6E1A0A4-0000-4000-8000-000000000001");

        let mut store = store(&fake);
        let device = device_with(
            None,
            Some(LeKeys {
                ltk: Some(sc_ltk(&"AA".repeat(16))),
                peripheral_ltk: None,
                irk: Some("BB".repeat(16)),
                irk_encoding: Some("windows".into()),
                csrk_local: None,
                csrk_remote: None,
                address_type: Some("random".into()),
            }),
        );
        store.write_device("48:D7:05:B3:B3:C6", &device).unwrap();

        let calls = fake.adds();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].label.as_deref(),
            Some("B6E1A0A4-0000-4000-8000-000000000001")
        );
        let written = parse_secret_bytes(&calls[0].secret).unwrap();
        let dictionary = written.as_dictionary().unwrap();
        // Unknown top-level keys survive.
        assert_eq!(
            dictionary.get("Derive LKLTK").and_then(Value::as_data),
            Some(&[1u8][..])
        );
        assert_eq!(
            dictionary.get("Vendor Private").and_then(Value::as_string),
            Some("keep me")
        );
        assert!(dictionary.get("Local CSRK").is_some());
        assert!(dictionary.get("Remote Sign Counter").is_some());

        let remote = dictionary
            .get("Remote Encryption")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(
            remote.get("Long-term Key").and_then(Value::as_data),
            Some(&[0xAAu8; 16][..])
        );
        // Secure Connections: no stale legacy fields and no remote type.
        assert!(!remote.contains_key("Encrypted Diversifier"));
        assert!(!remote.contains_key("Random Number"));
        assert!(!remote.contains_key("Long-term Key Type"));

        let local = dictionary
            .get("Local Encryption")
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(
            local.get("Long-term Key Type").and_then(Value::as_data),
            Some(&[3u8][..])
        );
        // Unknown nested field survives as well.
        assert_eq!(
            local.get("Vendor Nested").and_then(Value::as_string),
            Some("nested")
        );
    }

    #[test]
    fn failed_add_restores_the_previous_secret() {
        let fake = FakeBackend::default();
        let account = "Random D1:02:38:A1:49:B0";
        fake.seed(LE_SERVICE, account, LE_SECRET);
        fake.fail_add_times(LE_SERVICE, account, 1);
        let old = fake.stored(LE_SERVICE, account).unwrap();

        let mut store = store(&fake);
        let device = device_with(
            None,
            Some(LeKeys {
                ltk: Some(sc_ltk(&"AA".repeat(16))),
                irk: None,
                irk_encoding: None,
                address_type: Some("random".into()),
                ..Default::default()
            }),
        );
        let error = store
            .write_device("48:D7:05:B3:B3:C6", &device)
            .unwrap_err()
            .to_string();
        assert!(error.contains("previous secret was restored"), "{error}");
        assert_eq!(fake.stored(LE_SERVICE, account).unwrap(), old);
        let calls = fake.adds();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].secret, old);
    }

    #[test]
    fn failed_add_and_failed_restore_report_both_texts() {
        let fake = FakeBackend::default();
        let account = "Random D1:02:38:A1:49:B0";
        fake.seed(LE_SERVICE, account, LE_SECRET);
        fake.fail_add_times(LE_SERVICE, account, 2);

        let mut store = store(&fake);
        let device = device_with(
            None,
            Some(LeKeys {
                ltk: Some(sc_ltk(&"AA".repeat(16))),
                irk: None,
                irk_encoding: None,
                address_type: Some("random".into()),
                ..Default::default()
            }),
        );
        let error = store
            .write_device("48:D7:05:B3:B3:C6", &device)
            .unwrap_err()
            .to_string();
        assert!(error.contains("simulated add-generic-password failure"), "{error}");
        assert!(error.contains("Restoring the previous secret also failed"), "{error}");
        assert!(error.contains("The item is missing"), "{error}");
        assert!(fake.stored(LE_SERVICE, account).is_none());
    }

    #[test]
    fn failed_le_write_rolls_back_the_classic_item() {
        let fake = FakeBackend::default();
        let classic_account = "D1:02:38:A1:49:B0";
        let le_account = "Random D1:02:38:A1:49:B0";
        fake.seed(CLASSIC_SERVICE, classic_account, CLASSIC_SECRET);
        fake.seed(LE_SERVICE, le_account, LE_SECRET);
        fake.fail_add_times(LE_SERVICE, le_account, 2);
        let old_classic = fake.stored(CLASSIC_SERVICE, classic_account).unwrap();

        let mut store = store(&fake);
        let device = device_with(
            Some(ClassicKeys {
                link_key: "11".repeat(16),
                key_type: 5,
                pin_length: 0,
            }),
            Some(LeKeys {
                ltk: Some(sc_ltk(&"AA".repeat(16))),
                irk: None,
                irk_encoding: None,
                address_type: Some("random".into()),
                ..Default::default()
            }),
        );
        let error = store
            .write_device("48:D7:05:B3:B3:C6", &device)
            .unwrap_err()
            .to_string();
        assert!(error.contains("previously written keychain item(s) were restored"), "{error}");
        assert_eq!(fake.stored(CLASSIC_SERVICE, classic_account).unwrap(), old_classic);
        assert!(fake.stored(LE_SERVICE, le_account).is_none());
    }

    #[test]
    fn classic_write_preserves_unknown_keys_and_writes_local_address() {
        let fake = FakeBackend::default();
        let account = "D1:02:38:A1:49:B0";
        let old = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>LinkKey</key><string>BE-D3-24-C4-1B-6E-62-DD-3D-F9-C3-4E-42-60-8A-2E</string>
    <key>LinkKeyType</key><string>Authenticated</string>
    <key>LocalAddress</key><string>F0:18:98:3E:E7:A8</string>
    <key>Pincode</key><string>1234</string>
</dict>
</plist>
"#;
        fake.seed(CLASSIC_SERVICE, account, old);
        let mut store = store(&fake);
        let device = device_with(
            Some(ClassicKeys {
                link_key: "00112233445566778899AABBCCDDEEFF".into(),
                key_type: 5,
                pin_length: 0,
            }),
            None,
        );
        store.write_device("11:22:33:44:55:66", &device).unwrap();
        let calls = fake.adds();
        assert_eq!(calls.len(), 1);
        let written = parse_secret_bytes(&calls[0].secret).unwrap();
        let dictionary = written.as_dictionary().unwrap();
        assert_eq!(
            dictionary.get("LinkKey").and_then(Value::as_string),
            Some("00-11-22-33-44-55-66-77-88-99-AA-BB-CC-DD-EE-FF")
        );
        assert_eq!(
            dictionary.get("LinkKeyType").and_then(Value::as_string),
            Some("Authenticated")
        );
        assert_eq!(
            dictionary.get("LocalAddress").and_then(Value::as_string),
            Some("11:22:33:44:55:66")
        );
        assert_eq!(
            dictionary.get("Pincode").and_then(Value::as_string),
            Some("1234")
        );
    }

    #[test]
    fn hex_encoded_and_generated_secrets_round_trip() {
        let secret = parse(LE_SECRET);
        let mut xml = Vec::new();
        secret.to_writer_xml(&mut xml).unwrap();
        let hex_secret = hex::encode(&xml);
        assert_eq!(parse(&hex_secret), secret);

        let le = le_secret(&LeKeys {
            ltk: Some(crate::bluetooth::LeLongTermKey {
                key: "000102030405060708090A0B0C0D0E0F".into(),
                authenticated: Some(3),
                enc_size: Some(16),
                ediv: Some(0),
                rand: Some(0),
            }),
            peripheral_ltk: Some(sc_ltk(&"11".repeat(16))),
            irk: Some("00112233445566778899AABBCCDDEEFF".into()),
            irk_encoding: Some("windows".into()),
            csrk_local: None,
            csrk_remote: None,
            address_type: Some("random".into()),
        })
        .unwrap();
        let parsed = le_from_secret(&le, "random").unwrap().unwrap();
        assert_eq!(parsed.ltk.unwrap().key, "000102030405060708090A0B0C0D0E0F");
        assert_eq!(parsed.irk.unwrap(), "00112233445566778899AABBCCDDEEFF");
        let peripheral = parsed.peripheral_ltk.unwrap();
        // Secure Connections has one shared key: a stale legacy Local key is
        // replaced by the current device key, and the local type is written.
        assert_eq!(peripheral.key, "000102030405060708090A0B0C0D0E0F");
        assert_eq!(peripheral.authenticated, Some(3));
    }

    #[test]
    fn secure_connections_write_replaces_a_stale_legacy_local_key() {
        let fake = FakeBackend::default();
        let account = "Random D1:02:38:A1:49:B0";
        // An older legacy pairing left a different Local Encryption key with
        // EDIV/RAND; the shared file now holds a Secure Connections key.
        let stale = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>Remote Encryption</key>
    <dict>
        <key>Long-term Key</key>
        <data>ke/BOpl1khoz1kVqE4RtHQ==</data>
        <key>Long-term Key Length</key>
        <data>EA==</data>
        <key>Long-term Key Type</key>
        <data>Aw==</data>
    </dict>
    <key>Local Encryption</key>
    <dict>
        <key>Long-term Key</key>
        <data>+F9oXIsO1odNsJcvlFhUWw==</data>
        <key>Long-term Key Length</key>
        <data>EA==</data>
        <key>Long-term Key Type</key>
        <data>AA==</data>
        <key>Encrypted Diversifier</key>
        <data>IPk=</data>
        <key>Random Number</key>
        <data>hf1FxV7GTfo=</data>
    </dict>
</dict>
</plist>
"#;
        fake.seed(LE_SERVICE, account, stale);

        let desired = device_with(
            None,
            Some(LeKeys {
                ltk: Some(sc_ltk("91EFC13A9975921A33D6456A13846D1D")),
                // Even a stale peripheral record must not override the SC
                // mirror: Secure Connections has one shared key.
                peripheral_ltk: Some(crate::bluetooth::LeLongTermKey {
                    key: "F85F685C8B0ED6874DB0972F9458545B".into(),
                    authenticated: Some(0),
                    enc_size: Some(16),
                    ediv: Some(0xF920),
                    rand: Some(0xFA4D_C65E_C545_FD85),
                }),
                irk_encoding: Some("windows".into()),
                address_type: Some("random".into()),
                ..Default::default()
            }),
        );
        let mut store = store(&fake);
        store.write_device("48:D7:05:B3:B3:C6", &desired).unwrap();

        let written = parse_secret_bytes(&fake.stored(LE_SERVICE, account).unwrap()).unwrap();
        let local = written
            .as_dictionary()
            .and_then(|root| root.get("Local Encryption"))
            .and_then(Value::as_dictionary)
            .unwrap();
        assert_eq!(
            local.get("Long-term Key").and_then(Value::as_data),
            Some(&[0x91u8, 0xEF, 0xC1, 0x3A, 0x99, 0x75, 0x92, 0x1A, 0x33, 0xD6, 0x45, 0x6A, 0x13, 0x84, 0x6D, 0x1D][..])
        );
        assert_eq!(
            local.get("Long-term Key Type").and_then(Value::as_data),
            Some(&[3u8][..])
        );
        assert!(!local.contains_key("Encrypted Diversifier"));
        assert!(!local.contains_key("Random Number"));

        // Read back the way the manager does: the projection is stable, so a
        // repeated sync must not rewrite the item again.
        let read = store.read_device("D1:02:38:A1:49:B0").unwrap().unwrap();
        assert_eq!(
            super::super::store::projection(&read),
            super::super::store::projection(&desired)
        );
    }

    #[test]
    fn classic_local_address_is_checked_against_the_adapter() {
        let secret = parse(CLASSIC_SECRET);
        let classic = classic_from_secret_for_adapter(
            &secret,
            Some("F0:18:98:3E:E7:A8"),
        )
        .unwrap();
        assert_eq!(classic.link_key, "BED324C41B6E62DD3DF9C34E42608A2E");
        let error = classic_from_secret_for_adapter(&secret, Some("11:22:33:44:55:66"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("F0:18:98:3E:E7:A8"), "{error}");
        assert!(error.contains("11:22:33:44:55:66"), "{error}");
        // Callers that do not know the adapter keep working.
        assert!(classic_from_secret_for_adapter(&secret, None).is_ok());
    }

    #[test]
    fn read_device_for_adapter_rejects_a_classic_item_from_another_adapter() {
        let fake = FakeBackend::default();
        fake.seed(CLASSIC_SERVICE, "D1:02:38:A1:49:B0", CLASSIC_SECRET);
        let store = store(&fake);
        // The stored LocalAddress is F0:18:98:3E:E7:A8.
        let device = store
            .read_device_for_adapter("D1:02:38:A1:49:B0", "F0:18:98:3E:E7:A8")
            .unwrap()
            .unwrap();
        assert!(device.classic.is_some());
        let error = store
            .read_device_for_adapter("D1:02:38:A1:49:B0", "11:22:33:44:55:66")
            .unwrap_err()
            .to_string();
        assert!(error.contains("LocalAddress"), "{error}");
        // A call without an adapter still works (read-only callers).
        assert!(store
            .read_device("D1:02:38:A1:49:B0")
            .unwrap()
            .is_some());
    }

    #[test]
    fn generated_classic_secret_round_trips() {
        let classic = ClassicKeys {
            link_key: "00112233445566778899AABBCCDDEEFF".into(),
            key_type: 5,
            pin_length: 0,
        };
        let secret = classic_secret(&classic, "34:2E:B6:91:8B:26").unwrap();
        assert_eq!(classic_from_secret(&secret).unwrap(), classic);
        let unsupported = ClassicKeys {
            link_key: "00112233445566778899AABBCCDDEEFF".into(),
            key_type: 9,
            pin_length: 0,
        };
        assert!(classic_secret(&unsupported, "34:2E:B6:91:8B:26").is_err());
    }

    #[test]
    fn stored_devices_are_enumerated_for_the_import_snapshot() {
        let fake = FakeBackend::default();
        fake.seed(CLASSIC_SERVICE, "D1:02:38:A1:49:B0", CLASSIC_SECRET);
        fake.seed(LE_SERVICE, "Public AA:BB:CC:DD:EE:FF", LE_SECRET);
        // Accounts that are not device addresses cannot be read as bonds.
        fake.seed(CLASSIC_SERVICE, "not-a-mac", CLASSIC_SECRET);
        let store = store(&fake);
        let mut devices = store.list_devices("F0:18:98:3E:E7:A8").unwrap();
        devices.sort_by(|left, right| left.mac_address.cmp(&right.mac_address));
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].mac_address, "AA:BB:CC:DD:EE:FF");
        assert!(devices[0].classic.is_none());
        assert_eq!(
            devices[0]
                .le
                .as_ref()
                .and_then(|le| le.address_type.as_deref()),
            Some("public")
        );
        assert_eq!(devices[1].mac_address, "D1:02:38:A1:49:B0");
        assert!(devices[1].classic.is_some());
        assert!(devices[1].le.is_none());
    }

    #[test]
    fn keychain_dump_accounts_are_selected_per_service() {
        let dump = "keychain: \"/Library/Keychains/System.keychain\"\n\
                    class: \"genp\"\n\
                    attributes:\n\
                    \x20   \"acct\"<blob>=\"Public AA:BB:CC:DD:EE:FF\"\n\
                    \x20   \"svce\"<blob>=\"BluetoothLE\"\n\
                    class: \"genp\"\n\
                    attributes:\n\
                    \x20   \"acct\"<blob>=\"D1:02:38:A1:49:B0\"\n\
                    \x20   \"svce\"<blob>=\"MobileBluetooth\"\n";
        assert_eq!(
            parse_dump_keychain_accounts(dump, LE_SERVICE),
            vec!["Public AA:BB:CC:DD:EE:FF".to_string()]
        );
        assert_eq!(
            parse_dump_keychain_accounts(dump, CLASSIC_SERVICE),
            vec!["D1:02:38:A1:49:B0".to_string()]
        );
    }
}
