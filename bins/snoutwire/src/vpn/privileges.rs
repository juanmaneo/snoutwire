// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::io;

pub(super) fn ensure_supported() -> io::Result<()> {
    snoutwire_nic_hal::ensure_easy_vpn_supported()
}

pub(super) fn restrict() -> io::Result<()> {
    snoutwire_nic_hal::restrict_runtime()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_uses_the_platform_support_check() {
        if cfg!(target_os = "linux") {
            assert!(ensure_supported().is_ok());
        } else {
            assert_eq!(
                ensure_supported()
                    .expect_err("unsupported easy VPN platform")
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn runtime_restrictions_are_platform_specific() {
        if cfg!(target_os = "linux") {
            std::thread::spawn(|| restrict().expect("reduce runtime privileges"))
                .join()
                .expect("restricted thread");
        } else {
            assert_eq!(
                restrict()
                    .expect_err("unsupported runtime restriction")
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }
    }
}
