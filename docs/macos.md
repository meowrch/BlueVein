# BlueVein on macOS

This document describes the macOS backend: where pairing keys are stored on
each macOS generation, how BlueVein applies changes, how the EFI share is found
on Intel and Apple Silicon, how the launchd service is laid out, and which parts
are not verified on real hardware yet.

Scope: macOS 10.13 (High Sierra) through 26/27, Intel and Apple Silicon.
BlueVein keeps the keys of devices already paired on this Mac in sync and, for
Classic (BR/EDR), imports a bond that exists only in the other OS: it
writes the `MobileBluetooth` keychain item (or the 10.13–11 `LinkKeys` record)
with the shared LinkKey and the current adapter's `LocalAddress`, then restarts
bluetoothd, which rebuilds its device list from those items at startup. A
dual-mode record is imported as Classic only: the LE half is skipped with a
warning. LE pairing creation is not supported yet: it also needs a row in the
private `com.apple.MobileBluetooth.ledevices.paired.db` database, whose format
is not reconstructed; existing LE bonds are updated in place.

## 1. Two key stores

| macOS | Store | Selection |
|---|---|---|
| 10.13 – 11.x | `/private/var/root/Library/Preferences/com.apple.bluetoothd.plist` (root:wheel, `0600`) | legacy plist |
| 12.0 – 26/27 | `/Library/Keychains/System.keychain` | System keychain |

The boundary is macOS 12.0 Monterey: Hackintool switches on
`isOperatingSystemAtLeast(12,0,0)`, ArchWiki documents keychain access for
"Monterey or newer", and 12+ no longer keeps pairing keys in the bluetoothd
plist. Versions below 10.13 are unsupported (10.12 and older used `blued.plist`).

Selection is implemented in `src/macos/store.rs` (`storage_kind_for_version`)
from `sw_vers -productVersion`; `uname -r` is not used because Darwin release
numbers are not linear (24 = Sequoia 15, 25 = Tahoe 26, 26 skipped on 27).

### Keychain format (macOS 12+)

Generic-password items in the System keychain:

- Classic: service `MobileBluetooth`, account `AA:BB:CC:DD:EE:FF`, secret is an
  XML/binary plist with `LinkKey`, `LinkKeyType`, `LocalAddress`.
- LE: service `BluetoothLE`, account `Public AA:...` or `Random AA:...`, secret
  is an XML plist. Structure (no secrets here):

```
Remote Encryption: Long-term Key (16), Long-term Key Length (1),
                   Long-term Key Type (1), Encrypted Diversifier (2 LE),
                   Random Number (8 LE)
Local Encryption:  the same five fields for the key handed out by the Mac
top level:         Remote IRK (16), Remote/Local CSRK (16),
                   Remote/Local Sign Counter (4), Derive LKLTK (1)
```

`Long-term Key Type` is a bit field: bit0 = Authenticated (MITM), bit1 = Secure
Connections (`0` legacy/Just Works, `1` legacy/MITM, `2` SC/Just Works,
`3` SC/MITM). For SC there is no EDIV/RAND, and the Local key mirrors the Remote
LTK. The label of a LE item is the device UUID; classic items are keyed by
address and their `LocalAddress` is checked against the adapter address.

### Legacy plist format (10.13–11)

`LinkKeys` is a nested dictionary: adapter address (lowercase, dashes) → device
address → 16-byte link key. The link key is stored in **reverse** byte order
relative to Windows/BlueZ. The plist does not store the link-key type.

`SMPDistributionKeys` is adapter → device → dictionary with `LTK`, `LTKLength`,
`EDIV` (2 bytes, little-endian), `RAND` (8 bytes, little-endian), `IRK`,
`Address`, `AddressType`, `OriginalAddressType`, `MITMProtection` and optional
`LocalLTK`/`LocalLTKLength`/`LocalEDIV`/`LocalRAND`. IRK byte order in this plist
equals BlueZ order and is the reverse of the Windows registry order (the same
rule as for keychain items; see `tools/macos-irk-check.py`).

Device names and the paired-device lists on 10.13–11 live in
`/Library/Preferences/com.apple.Bluetooth.plist` (`DeviceCache`,
`PairedDevices`, `LEPairedDevices`); BlueVein reads names from
`system_profiler`, not from that file.

## 2. Version boundaries and SIP

What works with SIP enabled:

- Reading the legacy bluetoothd plist as root: SIP does not protect this
  runtime data. Writing it is not allowed with SIP on — see below.
- Reading/writing System keychain items through `security`/SecItem: SIP is not
  involved. Item ACLs are a separate problem (see §6).
- `pkill bluetoothd` on 10.13–15.x; `launchctl kickstart -k` until 14.3.

What needs SIP disabled:

- macOS 10.13–11: writing the legacy plist requires `csrutil status` to report
  `disabled` and a reboot before Bluetooth is enabled again; BlueVein refuses
  the write otherwise, so with SIP on 10.13–11 are read-only/export-only. The
  code path stops bluetoothd and writes the plist while the daemon is down.
  The confirmed community procedure (Bluetooth off → edit → reboot → Bluetooth
  on) also involves cfprefsd, which BlueVein does not kill; if keys do not
  survive a reboot on real hardware, 10.13–11 remain read-only/export-only.
- macOS 14.4+: `launchctl kickstart -k system/com.apple.bluetoothd` is refused
  by launchd policy (not SIP).
- macOS 26/27: with SIP enabled both `pkill bluetoothd` and `kickstart -k` are
  refused (`Operation not permitted while System Integrity Protection is
  engaged`). With SIP disabled, a reboot (or a working signal) is still needed
  to reload keys.

Practical wording used in the README: **writing keys on 10.13–11 requires SIP
off and a reboot; on macOS 14.4–15.x `launchctl kickstart -k` is refused
regardless of SIP, so BlueVein uses `pkill bluetoothd`, which works with SIP
on; on macOS 26/27 `pkill bluetoothd` also requires SIP off, otherwise imported
keys are applied after the next reboot.** `csrutil status` is parsed from its
text, never from the exit code (`csrutil` returns 0 for both enabled and
disabled). Custom configurations (`unknown (Custom Configuration)`) count as
"not fully disabled".

## 3. Applying changes

### macOS 12+ (System keychain)

1. BlueVein updates existing keychain items and can create a missing Classic
   item, with a delete + add pair: `security delete-generic-password`, then
   `add-generic-password -A -T /usr/sbin/bluetoothd`. The old secret and label
   are snapshotted first, the new secret is merged into the old plist so fields
   BlueVein does not own survive, and a failed `add` restores the previous
   secret (the two transports of one device are written as one transaction).
   `-U` is not used because on an item owned by bluetoothd it may merge the
   access list with an interactive confirmation prompt, so the item's identity
   and original ACL are not preserved; `-A` makes the item readable by any
   application without a prompt. A dual-mode device is written as Classic only:
   the LE half is skipped with a warning because it needs a `paired.db` row.
2. After a batch it runs `pkill bluetoothd`; launchd restarts the daemon with
   `KeepAlive`. bluetoothd reads keys when it builds the device list, so the
   restart is what makes new keys visible.
3. If the kill is refused (SIP on, macOS 26/27), the keys are applied after the
   next reboot. BlueVein logs that and does not retry in a loop.

### macOS 10.13–11 (legacy plist)

1. `csrutil status` must be `disabled`; otherwise the write is refused before
   anything is changed.
2. `launchctl kill SIGTERM system/com.apple.bluetoothd`, then `pkill -x
   bluetoothd` as fallback; BlueVein waits until the process is gone.
3. The plist is replaced atomically (temp file + rename) while bluetoothd is
   stopped.
4. The daemon is **not** restarted; BlueVein announces that the Mac must be
   rebooted before Bluetooth is turned on. launchd may restart bluetoothd after
   ~10 s (`ThrottleInterval`), so a reboot is the only reliable apply step.

The community procedure additionally disables Bluetooth power and kills
cfprefsd. BlueVein does not do either; this is the main unverified risk of the
legacy path (§7).

## 4. EFI / shared storage

BlueVein reads and writes `bluevein.json` in the root of a FAT32 EFI System
Partition (or a FAT32 image / directory backend).

### Intel Macs

The ESP is found with `diskutil list -plist` only (`Content == "EFI"` in
`AllDisksAndPartitions[].Partitions[]`); the human-readable output is localized
and is never parsed. Candidates are scored: existing `bluevein.json` (+4),
`EFI/Microsoft` (+2), internal disk (+1), read-only (−8). Only the chosen volume
is kept mounted; candidates that had to be mounted for the score are unmounted
again, and the chosen partition is reused for all reads/writes of the same
process. Unmounting on exit touches only volumes that BlueVein itself mounted: a
volume mounted before BlueVein started is left in place. The log names the
chosen partition identifier (`Using EFI system partition disk0s1 mounted at
...`). `doctor` never mounts volumes; it lists candidates and says whether
`bluevein.json` is already visible.

### Apple Silicon

The stock layout has no ESP at all: `disk0s1` is `Apple_APFS_ISC`, `disk0s2` is
the APFS container, `disk0s3` is `Apple_APFS_Recovery`. Options:

1. **Asahi Linux**: its installer creates a 500 MB FAT32 ESP on the internal
   disk; macOS can mount it (`diskutil mount disk0s4`, number may differ).
2. **External FAT32/exFAT volume**: mount it and set
   `BLUEVEIN_EFI_DEVICE=/Volumes/<name>`.
3. **FAT32 image**: `BLUEVEIN_EFI_DEVICE=/path/to/esp.img`. Windows cannot mount
   such an image natively; BlueVein reads it through its FAT32 backend.
4. A third-party installer can also create an ESP on Apple Silicon; macOS sees
   and mounts it, but BlueVein never repartitions the internal disk.

`BLUEVEIN_EFI_DEVICE` also accepts `/dev/diskXsY`/`diskXsY` (mounted on demand)
and a directory that is already a mounted volume. A missing absolute path or a
missing `.img` is an error, not a silent fallback.

## 5. launchd service

`bluevein install` (root) copies the running binary to
`/usr/local/libexec/bluevein` and `/usr/local/bin/bluevein`, creates
`/Library/Application Support/BlueVein` and `/Library/Logs/BlueVein`, and writes
`/Library/LaunchDaemons/com.bluevein.daemon.plist` (root:wheel `0644`,
`KeepAlive=true`, `--service`, `Umask=0027`, `ExitTimeOut=20`). The job runs in
the foreground; launchd captures stdout/stderr into
`/Library/Logs/BlueVein/bluevein.log`.

Commands: `sudo bluevein install|uninstall|start|stop`, `bluevein status`
(no root needed; reads `launchctl print`). Uninstall keeps the state directory
and the log. `BLUEVEIN_EFI_DEVICE` is **not** carried into the launchd job; set
it in the plist's `EnvironmentVariables` if the ESP needs an explicit path.
`sudo bluevein audit-sync` previews a synchronization without changing keys;
`sudo bluevein repair-efi-only` publishes the locally stored keys to the ESP
without local writes.

The daemon tolerates a temporary Bluetooth-off state: a failed startup
synchronization does not exit, the monitor keeps polling once per second and
retries the full synchronization (at most every 30 seconds) as soon as the
controller and key store are readable again. Missing ESP/root problems still
fail at startup with a message. SIGTERM/SIGINT are checked between
synchronization iterations and in the poll wait; a stop logs `shutting down on
SIGTERM`, skips further EFI/key writes and unmounts the ESP it mounted.

The release binaries are ad-hoc signed (no Developer ID or notarization), so a
downloaded file carries `com.apple.quarantine`. `install` removes the attribute
from the files it writes; if a binary is placed manually, clear it with
`xattr -d com.apple.quarantine /usr/local/libexec/bluevein` (and the same for
the `/usr/local/bin` copy) or with `xattr -d com.apple.quarantine ./bluevein`
before running it.

Logging: the macOS logger writes UTC timestamps (`[YYYY-MM-DD HH:MM:SS UTC]`),
stdout plus the log file; no rotation is performed. The system log file is
root-only and is opened lazily on the first log line of a command that needs it
(`sync-once`, `audit-sync`, the monitor loop, service management). `--help`,
`doctor` and `status` are console-only: they never create `/Library/Logs`, and
an ordinary-user run is silent about unwritable log locations.

## 6. Known limitations

- Classic key replacement and Classic import are supported, including the
  Classic half of a dual-mode record; the LE half of such an import is skipped
  with a warning. LE key replacement is supported, but LE pairing creation is
  not (it needs the private `paired.db`). While the local record has no LE
  element, LE differences alone do not mark the device for update, so a
  dual-mode shared record is not rewritten every 30 s; Classic differences are
  still applied. No unpair of the macOS device list is performed
  (`remove_device` removes keys and restarts bluetoothd, macOS may keep the
  device listed).
- Keychain ACL: items created by bluetoothd trust only bluetoothd. Reading
  their secret from a headless daemon can fail with `-25308`
  (`errSecInteractionNotAllowed`). Running BlueVein once from a logged-in
  session with "Always Allow" helps; `doctor` distinguishes "no items" (44),
  "ACL denied" (-25308) and other errors without printing secrets.
- One classic keychain item whose `LocalAddress` does not match the adapter
  makes the whole snapshot fail until it is re-paired or removed (deliberate
  safety choice).
- A CSRK-only difference does not trigger a rewrite (sign-counter byte order is
  unverified).
- 10.13–11 apply does not power off Bluetooth or restart cfprefsd; keys may not
  survive until reboot. **Not verified on real hardware.**
- `launchctl print` output is not an API; only the state line is parsed.
- Apple Silicon without Asahi has no ESP; the external-volume/image path is the
  only one.
- TCC ("Removable Volumes") can block a root daemon from external volumes; Full
  Disk Access for the binary is the workaround.

## 7. Diagnostics

```
bluevein doctor          # ordinary user: OS, SIP, ESP list, Bluetooth report, service
sudo bluevein doctor     # additionally keychain ACL and root-only details
```

`doctor` is read-only: it never mounts, writes, loads a service or prints a
secret. It checks:

1. `sw_vers -productVersion` + `uname -m` and which store will be used.
2. `csrutil status` text and version-specific SIP advice.
3. Whether it runs as root and which checks are limited otherwise.
4. `diskutil list -plist` ESP candidates (Intel) or the Apple Silicon
   explanation; `BLUEVEIN_EFI_DEVICE`; `bluevein.json` only if already mounted.
5. `System.keychain` existence/permissions and
   `security find-generic-password -s MobileBluetooth /Library/Keychains/System.keychain`
   **without `-w`**, classifying exit 44 / "could not be found" / −25308.
6. `system_profiler -xml SPBluetoothDataType` with a 10 s timeout: controller,
   `controller_state`, adapter address, connected/not-connected device counts.
7. `pgrep -x bluetoothd` and the expected storage file for the macOS version.
8. The launchd plist, `launchctl print system/com.bluevein.daemon` and the log.
9. A "Next steps" list built from the hints of all non-OK checks.

Exit code 0 means no critical (`✖`) problem; 1 means at least one. `!` findings
are warnings (for example SIP on, Bluetooth off, service not installed).

### Selftest report

`bluevein selftest [--report <path>] [--classic-import-test] [--le-import-test]
[--include-logs]` writes a Markdown report (default
`/tmp/bluevein-selftest-<timestamp>.md`) and prints its path plus a summary.

* Safe checks (no changes): `sw_vers`/`uname`/`csrutil`, the selected store,
  System keychain accounts and field summaries (names and sizes only; values are
  discarded), `system_profiler` controller/device counts, `pgrep bluetoothd`,
  `diskutil` ESPs and `bluevein.json`, the launchd job and the log.
* `--classic-import-test` (root): writes a `MobileBluetooth` item for the fake
  device `02:00:00:00:00:01` with a random Authenticated link key, restarts
  bluetoothd, checks `system_profiler`, then removes the item and verifies that
  the device disappears. `PASS`/`FAIL`/`NOT_VERIFIED` with the exact reason
  ("skipped: requires root", "skipped: no adapter", a refused `pkill`, ...).
* `--le-import-test` (root, experimental): copies `paired.db` (+ WAL/SHM) to
  `/tmp/bluevein-selftest-<timestamp>/`, verifies the copy by SHA-256, inserts
  one `PairedDevices` row for `02:00:00:00:00:02` (Public, UUID v4, times 0,
  NULL tags) using `/usr/bin/sqlite3`, creates a type-0 `BluetoothLE` keychain
  item, restarts bluetoothd and checks `system_profiler`. The row and item are
  removed afterwards; any error restores the database from the backup.
* Without root the safe checks still run and both tests report
  `NOT_VERIFIED` with `skipped: requires root`. The report never contains key
  material; log tails redact runs of 32+ hex digits.

Exit code 0 means the report was written (even when a test is `FAIL`); 1 is a
fatal error (not macOS, bad options, report cannot be written).

### IRK byte-order check

`tools/macos-irk-check.py` is a pure-Python (no dependencies) AES-128 `ah()`
implementation that tells whether an exported IRK resolves a device's current
resolvable private address as-is or reversed:

```sh
python3 -I tools/macos-irk-check.py --selftest
python3 -I tools/macos-irk-check.py <irk-hex> <rpa>   # rpa like 70:81:94:0D:FB:AA
```

Use it on a real Mac to confirm the byte order of an exported IRK without
touching Bluetooth state. BlueVein models the shared `bluevein.json` IRK in
Windows registry order; macOS keychain stores it reversed, the legacy plist in
BlueZ order. The script is diagnostic only; it never writes.

## 8. Building from Linux (cross-compilation)

No Apple SDK is needed for the pure-Rust macOS backend (no Foundation/Core
Foundation/IOKit). Toolchain: `cargo-zigbuild` + `zig`, tested with zig 0.17.1
and cargo-zigbuild 0.24.1.

```sh
export PATH="$HOME/.local/share/cargo/bin:$HOME/vms/bluevein-macos/tools/zig:$PATH"
export CARGO_HOME="$HOME/.local/share/cargo"
cd /path/to/BlueVein

# Intel, macOS 10.13+
MACOSX_DEPLOYMENT_TARGET=10.13 cargo zigbuild --release --target x86_64-apple-darwin

# Apple Silicon, macOS 11.0+
MACOSX_DEPLOYMENT_TARGET=11.0 cargo zigbuild --release --target aarch64-apple-darwin

# Universal2 (both slices 11.0+)
MACOSX_DEPLOYMENT_TARGET=11.0 cargo zigbuild --release --target universal2-apple-darwin
```

`tools/build-macos.sh` automates this: it builds the x86_64, arm64 and
universal2 binaries, ad-hoc signs x86_64 and universal2 with `rcodesign` (the
arm64 slice is already linker-signed by zig; without `rcodesign` the script
warns and copies the binaries unsigned), writes them to `dist/` with
`SHA256SUMS`, and accepts `--no-build` to reuse existing
`target/*/release/bluevein` binaries.

For a universal binary with a 10.13 Intel slice, build both targets separately
and merge with `rcodesign macho-universal-create`. zig ad-hoc signs the arm64
binary; an optional explicit signature is `rcodesign sign` on Linux or
`codesign --force --sign -` on the Mac, applied last.

Verification: `file` reports Mach-O x86_64/arm64/universal2;
`llvm-objdump --macho --private-headers` shows `LC_VERSION_MIN_MACOSX version
10.13` (x86_64) or `LC_BUILD_VERSION minos 11.0` (arm64) and only
`libSystem.B`/`libcharset`/`libiconv` as dylibs.

## 9. Checking on a real Mac (checklist)

Not verified on real hardware in this worktree — cross-compilation and unit
tests only. A Mac owner should check:

1. `bluevein doctor` as user and as root: all checks and their hints.
2. Pairing a device in macOS, then `bluevein sync-once`; confirm
   `bluevein.json` on the ESP and that the other OS sees the key. Then pair a
   Classic device on the other OS and confirm that macOS shows it as paired
   after BlueVein writes the `MobileBluetooth` item and restarts bluetoothd.
3. macOS 12+: keychain read/write, ACL prompts, exit code 44 and −25308
   behavior, and whether `pkill bluetoothd` applies keys without a reboot.
4. macOS 10.13–11: SIP off, stop/write/reboot; do the keys survive, or does
   cfprefsd/bluetoothd revert them? If not, treat 10.13–11 as read-only.
5. Secure Connections convergence: no `Updating keys` every 30 s for a device
   whose shared key has `ediv=0/rand=0`.
6. `install`/`uninstall`/`start`/`stop`/`status` and log content.
7. Intel ESP auto-detection, Apple Silicon with Asahi ESP and with an external
   FAT32 volume/image.
8. IRK byte order with `tools/macos-irk-check.py` on a device whose RPA is
   known from a Bluetooth sniffer or the device itself.

## 10. Confidence

Facts marked ✔ in the research notes come from decompiled bluetoothd, Apple
documentation, upstream sources or real transcripts. The following are
explicitly not verified end-to-end: the legacy 10.13–11 apply with a running
cfprefsd, keychain ACL behavior of items created by bluetoothd when written by
a third-party root daemon, `system_profiler` layouts on every macOS release,
and the launchd bootstrap/reboot race. Treat those as "not verified on real
hardware" until the checklist above is run.
