use std::ffi::{c_char, CString};

extern "C" {
    fn cpqa_macos_check_verification() -> i32;
    fn cpqa_macos_confirm(message: *const c_char) -> i32;
}

fn outcome(status: i32) -> Result<(), &'static str> {
    match status {
        0 => Ok(()),
        2 => Err("os_verification_cancelled"),
        3 => Err("os_verification_denied"),
        4 => Err("os_verification_timeout"),
        _ => Err("os_verification_unavailable"),
    }
}

pub fn check_availability() -> Result<(), &'static str> {
    outcome(unsafe { cpqa_macos_check_verification() })
}

pub fn confirm(message: &str) -> Result<(), &'static str> {
    let message = CString::new(message).map_err(|_| "os_verification_unavailable")?;
    outcome(unsafe { cpqa_macos_confirm(message.as_ptr()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_success_permits_key_use() {
        assert_eq!(outcome(0), Ok(()));
        for code in [1, 2, 3, 4, -1, 99] {
            assert!(outcome(code).is_err());
        }
    }

    #[test]
    fn checks_local_authentication_without_showing_a_prompt() {
        // Hosted CI may lack an enrolled login method; both are explicit outcomes.
        let result = check_availability();
        assert!(result.is_ok() || result == Err("os_verification_unavailable"));
    }
}
