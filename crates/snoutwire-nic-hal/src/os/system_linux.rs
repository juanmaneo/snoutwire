// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

use super::CpuTopologyError;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub fn host_name() -> io::Result<String> {
    Ok(rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned())
}

pub fn ensure_easy_vpn_supported() -> io::Result<()> {
    Ok(())
}

pub fn restrict_runtime() -> io::Result<()> {
    restrict_linux()
}

pub fn cpu_sibling_lists(usable: &[usize]) -> Result<Vec<(usize, String)>, CpuTopologyError> {
    cpu_sibling_lists_from(Path::new("/sys/devices/system/cpu"), usable)
}

fn cpu_sibling_lists_from(
    root: &Path,
    usable: &[usize],
) -> Result<Vec<(usize, String)>, CpuTopologyError> {
    usable
        .iter()
        .map(|cpu| {
            let path = root.join(format!("cpu{cpu}/topology/thread_siblings_list"));
            std::fs::read_to_string(path)
                .map(|siblings| (*cpu, siblings))
                .map_err(|error| CpuTopologyError {
                    cpu: *cpu,
                    reason: error.to_string(),
                })
        })
        .collect()
}

pub fn default_resolver_program() -> io::Result<PathBuf> {
    Ok(PathBuf::from("resolvectl"))
}

/// Registers the tunnel resolver with systemd-resolved on Linux.
pub fn register_resolver(
    program: &Path,
    interface: &str,
    server: std::net::Ipv4Addr,
) -> Result<(), String> {
    let server = server.to_string();
    let routing = "~snout";
    let steps: [[&str; 3]; 3] = [
        ["default-route", interface, "false"],
        ["domain", interface, routing],
        ["dns", interface, &server],
    ];
    steps.iter().try_for_each(|args| {
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|error| format!("cannot run {}: {error}", program.display()))?;
        output.status.success().then_some(()).ok_or_else(|| {
            format!(
                "`{} {}` failed: {}",
                program.display(),
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        })
    })
}

fn restrict_linux() -> io::Result<()> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};
    use rustix::thread::{self, CapabilitySet, CapabilitySets};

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
    })
    .map_err(io::Error::from)
}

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

fn lock_down() -> rustix::io::Result<()> {
    use rustix::thread;

    lock_down_with(
        &thread::capabilities_secure_bits,
        &mut thread::set_capabilities_secure_bits,
        &mut thread::remove_capability_from_bounding_set,
    )
}

fn lock_down_with(
    get_secure_bits: &dyn Fn() -> rustix::io::Result<rustix::thread::CapabilitiesSecureBits>,
    set_secure_bits: &mut dyn FnMut(
        rustix::thread::CapabilitiesSecureBits,
    ) -> rustix::io::Result<()>,
    remove_capability: &mut dyn FnMut(rustix::thread::CapabilitySet) -> rustix::io::Result<()>,
) -> rustix::io::Result<()> {
    use rustix::thread::CapabilitiesSecureBits;

    get_secure_bits()
        .and_then(|bits| {
            set_secure_bits(
                bits | CapabilitiesSecureBits::NO_ROOT
                    | CapabilitiesSecureBits::NO_ROOT_LOCKED
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE_LOCKED,
            )
        })
        .and_then(|()| remove_bounding_capabilities(remove_capability))
}

fn remove_bounding_capabilities(
    remove_capability: &mut dyn FnMut(rustix::thread::CapabilitySet) -> rustix::io::Result<()>,
) -> rustix::io::Result<()> {
    use rustix::io::Errno;
    use rustix::thread::CapabilitySet;

    (0..64)
        .map(|bit| remove_capability(CapabilitySet::from_bits_retain(1_u64 << bit)))
        .find(Result::is_err)
        .unwrap_or(Ok(()))
        .or_else(|error| (error == Errno::INVAL).then_some(()).ok_or(error))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn system_host_name_is_available() {
        assert!(!host_name().expect("system host name").is_empty());
    }

    #[test]
    fn default_resolver_program_matches_the_platform() {
        assert_eq!(
            default_resolver_program().expect("Linux resolver program"),
            PathBuf::from("resolvectl")
        );
    }

    #[test]
    fn linux_runtime_capability_restrictions_are_inherited_across_exec() {
        std::thread::spawn(|| {
            restrict_runtime().expect("reduce runtime privileges");
            let sets = rustix::thread::capabilities(None).expect("capabilities");
            assert!(sets.effective.is_empty());
            assert!(sets.permitted.is_empty());
            assert!(sets.inheritable.is_empty());
            assert!(rustix::thread::set_no_new_privs(false).is_err());
            let output = Command::new("cat")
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
    fn lock_down_is_attempted_only_with_the_capability_to_do_it() {
        use rustix::thread::CapabilitySet;
        assert_eq!(locked_if_permitted(CapabilitySet::empty(), refused), Ok(()));
        assert_eq!(
            locked_if_permitted(CapabilitySet::SETPCAP, refused),
            Err(rustix::io::Errno::PERM)
        );
    }

    #[test]
    fn lock_down_sets_secure_bits_and_propagates_failures() {
        use rustix::io::Errno;
        use rustix::thread::{CapabilitiesSecureBits, CapabilitySet};
        use std::cell::{Cell, RefCell};

        let configured = Cell::new(None);
        let removed = RefCell::new(Vec::new());
        let successful_get = || Ok(CapabilitiesSecureBits::empty());
        let mut successful_set = |bits| {
            configured.set(Some(bits));
            Ok(())
        };
        let mut remove_capability = |capability| {
            removed.borrow_mut().push(capability);
            Ok(())
        };
        lock_down_with(&successful_get, &mut successful_set, &mut remove_capability)
            .expect("the injected system operations succeed");
        assert_eq!(
            configured.get(),
            Some(
                CapabilitiesSecureBits::NO_ROOT
                    | CapabilitiesSecureBits::NO_ROOT_LOCKED
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE
                    | CapabilitiesSecureBits::NO_CAP_AMBIENT_RAISE_LOCKED
            )
        );
        assert_eq!(removed.borrow().len(), 64);
        assert_eq!(removed.borrow()[0], CapabilitySet::from_bits_retain(1));
        assert_eq!(
            removed.borrow()[63],
            CapabilitySet::from_bits_retain(1_u64 << 63)
        );

        let failed_get = || Err(Errno::PERM);
        assert_eq!(
            lock_down_with(&failed_get, &mut successful_set, &mut remove_capability),
            Err(Errno::PERM)
        );
        let mut failed_set = |_| Err(Errno::PERM);
        assert_eq!(
            lock_down_with(&successful_get, &mut failed_set, &mut remove_capability),
            Err(Errno::PERM)
        );
    }

    #[test]
    fn bounding_capability_removal_accepts_kernel_limit_but_propagates_other_errors() {
        use rustix::io::Errno;

        let mut attempts = 0;
        assert_eq!(
            remove_bounding_capabilities(&mut |_| {
                attempts += 1;
                if attempts == 5 {
                    Err(Errno::INVAL)
                } else {
                    Ok(())
                }
            }),
            Ok(())
        );
        assert_eq!(attempts, 5);

        assert_eq!(
            remove_bounding_capabilities(&mut |_| Err(Errno::PERM)),
            Err(Errno::PERM)
        );

        let mut attempts = 0;
        assert_eq!(
            remove_bounding_capabilities(&mut |_| {
                attempts += 1;
                Ok(())
            }),
            Ok(())
        );
        assert_eq!(attempts, 64);
    }

    #[test]
    fn lock_down_adapter_runs_only_in_an_isolated_thread() {
        std::thread::spawn(|| {
            let _ = lock_down();
        })
        .join()
        .expect("lockdown thread");
    }

    #[test]
    fn cpu_sibling_lists_are_read_from_sysfs_and_report_the_cpu_on_failure() {
        let root =
            std::env::temp_dir().join(format!("snoutwire-cpu-siblings-{}", std::process::id()));
        let topology = root.join("cpu3/topology");
        std::fs::create_dir_all(&topology).expect("topology directory");
        std::fs::write(topology.join("thread_siblings_list"), "3,7\n").expect("sibling list");
        assert_eq!(
            cpu_sibling_lists_from(&root, &[3]).expect("read topology"),
            vec![(3, "3,7\n".into())]
        );
        let error = cpu_sibling_lists_from(&root, &[4]).expect_err("missing topology");
        assert_eq!(error.cpu, 4);
        std::fs::remove_dir_all(root).expect("temporary topology");
    }

    #[test]
    fn systemd_resolver_registration_runs_all_three_steps() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("snoutwire-resolved-{}", std::process::id()));
        std::fs::create_dir_all(&root).expect("temporary directory");
        let calls = root.join("calls");
        let program = root.join("resolvectl");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                calls.display()
            ),
        )
        .expect("resolver script");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
            .expect("executable script");
        register_resolver(&program, "tun0", std::net::Ipv4Addr::LOCALHOST)
            .expect("resolver registration");
        assert_eq!(
            std::fs::read_to_string(&calls).expect("calls"),
            "default-route tun0 false\ndomain tun0 ~snout\ndns tun0 127.0.0.1\n"
        );

        let refusal = root.join("refusal");
        std::fs::write(&refusal, "#!/bin/sh\necho denied >&2\nexit 1\n").expect("refusal script");
        std::fs::set_permissions(&refusal, std::fs::Permissions::from_mode(0o700))
            .expect("executable refusal script");
        let error = register_resolver(&refusal, "tun0", std::net::Ipv4Addr::LOCALHOST)
            .expect_err("resolver refusal");
        assert!(error.contains("default-route tun0 false"));
        assert!(error.contains("denied"));

        let error = register_resolver(&root.join("missing"), "tun0", std::net::Ipv4Addr::LOCALHOST)
            .expect_err("missing resolver program");
        assert!(error.contains("cannot run"));
        std::fs::remove_dir_all(root).expect("temporary directory");
    }
}
