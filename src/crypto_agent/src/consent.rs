#[cfg(windows)]
mod windows_hello;

#[cfg(windows)]
pub use windows_hello::{check_availability, confirm};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{check_availability, confirm};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{check_availability, confirm};

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn check_availability() -> Result<(), &'static str> {
    Err("os_verification_unsupported")
}
#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn confirm(_message: &str) -> Result<(), &'static str> {
    check_availability()
}
