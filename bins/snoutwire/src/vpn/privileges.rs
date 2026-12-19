// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Linux setup capabilities are not needed to use an already-open TUN/socket.
use std::io;

/// Irreversible for the calling thread and inherited by its future threads and
/// children. Call after device setup, before starting the IPFS or discovery workers.
/// This reduces privileges, but does not change UID or isolate the filesystem.
pub(super) fn restrict() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, Resource, Rlimit};
        use rustix::thread::{self, CapabilitySet, CapabilitySets};

        // Each step only lowers what the thread already holds, so none of them
        // fails on its own; they are chained rather than checked one by one.
        let empty = CapabilitySet::empty();
        rustix::process::setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .and_then(|()| rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable))
        .and_then(|()| thread::set_no_new_privs(true))
        .and_then(|()| thread::clear_ambient_capability_set())
        .and_then(|()| thread::capabilities(None))
        .and_then(|sets| locked_if_permitted(sets.effective, lock_down))
        .and_then(|()| {
            thread::set_capabilities(
                None,
                CapabilitySets {
                    effective: empty,
                    permitted: empty,
                    inheritable: empty,
                },
            )
        })?;
    }
    Ok(())
}

// Only a thread with `CAP_SETPCAP` can lock itself down. The lock is passed in
// so that both outcomes are testable whatever the privileges of the test run.
#[cfg(target_os = "linux")]
fn locked_if_permitted(
    effective: rustix::thread::CapabilitySet,
    lock: fn() -> rustix::io::Result<()>,
) -> rustix::io::Result<()> {
    if effective.contains(rustix::thread::CapabilitySet::SETPCAP) {
        lock()
    } else {
        Ok(())
    }
}

// With `CAP_SETPCAP`, the secure bits are locked and the bounding set emptied,
// so that no later `exec` can regain anything.
#[cfg(target_os = "linux")]
fn lock_down() -> rustix::io::Result<()> {
    use rustix::io::Errno;
    use rustix::thread::{self, CapabilitiesSecureBits, CapabilitySet};

    thread::capabilities_secure_bits()
        .and_then(|bits| {
            thread::set_capabilities_secure_bits(
                bits | CapabilitiesSecureBits::NO_ROOT
                    | CapabilitiesSecureBits::NO_ROOT_LOCKED
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE_LOCKED,
            )
        })
        .and_then(|()| {
            // Linux numbers capabilities consecutively. Stop at the kernel's
            // last supported capability, rather than hard-coding today's list.
            (0..64)
                .map(|bit| {
                    thread::remove_capability_from_bounding_set(CapabilitySet::from_bits_retain(
                        1_u64 << bit,
                    ))
                })
                .find(Result::is_err)
                .unwrap_or(Ok(()))
                .or_else(|error| (error == Errno::INVAL).then_some(()).ok_or(error))
        })
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn restriction_is_inherited_across_exec_and_cannot_be_undone() {
        // A fresh test thread prevents irreversible per-thread restrictions from
        // changing the harness thread that starts other tests.
        std::thread::spawn(|| {
            restrict().expect("reduce runtime privileges");
            let sets = rustix::thread::capabilities(None).expect("capabilities");
            assert!(sets.effective.is_empty());
            assert!(sets.permitted.is_empty());
            assert!(sets.inheritable.is_empty());
            assert!(rustix::thread::set_no_new_privs(false).is_err());
            let output = std::process::Command::new("cat")
                .arg("/proc/self/status")
                .output()
                .expect("exec unprivileged child");
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).expect("status");
            for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
                let value = text
                    .lines()
                    .find_map(|line| line.strip_prefix(field))
                    .expect("capability field");
                assert_eq!(value.trim(), "0000000000000000", "{field}");
            }
            assert!(text.lines().any(|line| line == "NoNewPrivs:\t1"));
        })
        .join()
        .expect("restricted thread");
    }

    fn refused() -> rustix::io::Result<()> {
        Err(rustix::io::Errno::PERM)
    }

    #[test]
    fn the_lock_down_is_attempted_only_with_the_capability_to_do_it() {
        use rustix::thread::CapabilitySet;
        assert_eq!(locked_if_permitted(CapabilitySet::empty(), refused), Ok(()));
        assert_eq!(
            locked_if_permitted(CapabilitySet::SETPCAP, refused),
            Err(rustix::io::Errno::PERM)
        );
    }
}
