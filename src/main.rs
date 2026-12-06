mod bluetooth;
mod config;
mod efi;
mod logger;
mod sync;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "macos")]
mod macos;

// The macOS backend is also compiled on Linux for `cargo test` so its
// byte-order, plist-parsing and version-selection tests run on the acceptance
// host. Windows keeps its own test target free of macOS-only dependencies.
#[cfg(all(test, target_os = "linux"))]
#[allow(dead_code)]
mod macos;

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "windows")]
    return windows::run();

    #[cfg(target_os = "linux")]
    return linux::run();

    #[cfg(target_os = "macos")]
    return macos::run();
}
