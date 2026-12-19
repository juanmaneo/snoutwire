// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Filesystem confinement for the IPFS worker, entered by the worker itself
//! before it starts any thread.
use std::io;
use std::path::Path;

/// The name the worker runs under, as shown in `/proc/PID/comm`.
pub const WORKER_NAME: &str = "snout-ipfs";

/// Confines this process: only `repo` stays writable, a few system files stay
/// readable, and the VPN's identity, group and post-quantum files beside the
/// repository are out of reach. The process must be single-threaded and hold no
/// capabilities, and it dies with `parent`.
///
/// # Errors
/// Fails when a precondition does not hold or Landlock cannot be fully enforced.
pub fn confine(repo: &Path, parent: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        entered(repo, parent, Path::new("/proc/self/task"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (repo, parent);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the IPFS worker sandbox requires Linux Landlock",
        ))
    }
}

// `tasks` lists the threads of this process.
#[cfg(target_os = "linux")]
fn entered(repo: &Path, parent: u32, tasks: &Path) -> io::Result<()> {
    attached(
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL)),
        parent,
    )?;
    let repo = repo.canonicalize()?;
    single_threaded(std::fs::read_dir(tasks))?;
    restrict(&repo)?;
    rustix::thread::set_name(c"snout-ipfs").map_err(io::Error::from)
}

// The death signal is armed before the parent is compared, so a supervisor that
// exited between spawning and this check cannot leave an orphan daemon behind.
#[cfg(target_os = "linux")]
fn attached(armed: rustix::io::Result<()>, parent: u32) -> io::Result<()> {
    armed?;
    if rustix::process::getppid().map(|pid| pid.as_raw_pid() as u32) != Some(parent) {
        return Err(io::Error::other(
            "the VPN supervisor exited before the IPFS worker started",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn single_threaded(tasks: io::Result<std::fs::ReadDir>) -> io::Result<()> {
    if tasks?.count() != 1 {
        return Err(io::Error::other(
            "the IPFS worker must be single-threaded when it enters its sandbox",
        ));
    }
    Ok(())
}

// Do not allow /etc or the caller's home as a whole: either can contain the
// node's group secret. Proc access is restricted to this worker's own tree.
#[cfg(target_os = "linux")]
const SYSTEM_PATHS: [&str; 16] = [
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/localtime",
    "/etc/ssl/certs",
    "/usr/share/zoneinfo",
    "/usr/local/share/ca-certificates",
    "/proc/self",
    "/dev/urandom",
    "/dev/random",
];

#[cfg(target_os = "linux")]
fn restrict(repo: &Path) -> io::Result<()> {
    confined(rustix::thread::capabilities(None), repo)
}

// `capabilities` is the calling thread's capability sets.
#[cfg(target_os = "linux")]
fn confined(
    capabilities: rustix::io::Result<rustix::thread::CapabilitySets>,
    repo: &Path,
) -> io::Result<()> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreated,
        RulesetCreatedAttr, path_beneath_rules,
    };
    unprivileged(capabilities)?;
    crate::private::directory(repo)?;
    let abi = ABI::V3;
    let read_only = allowlist(
        repo,
        SYSTEM_PATHS
            .iter()
            .map(|path| Path::new(path).canonicalize()),
    )?;
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(abi))
        .and_then(Ruleset::create)
        .and_then(|ruleset| {
            ruleset.add_rules(path_beneath_rules(&read_only, AccessFs::from_read(abi)))
        })
        .and_then(|ruleset| ruleset.add_rules(path_beneath_rules([repo], AccessFs::from_all(abi))))
        .and_then(|ruleset| {
            ruleset.add_rules(path_beneath_rules(
                ["/dev/null"],
                AccessFs::ReadFile | AccessFs::WriteFile,
            ))
        })
        .and_then(RulesetCreated::restrict_self)
        .map_err(|error| io::Error::other(format!(
            "cannot enforce the IPFS worker sandbox: {error}; enable Landlock ABI 3 or newer (Linux 6.2+)"
        )))?;
    enforced(status.ruleset, status.no_new_privs)
}

#[cfg(target_os = "linux")]
fn unprivileged(sets: rustix::io::Result<rustix::thread::CapabilitySets>) -> io::Result<()> {
    let sets = sets?;
    if !sets.effective.is_empty() || !sets.permitted.is_empty() || !sets.inheritable.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the IPFS worker must start without capabilities",
        ));
    }
    Ok(())
}

// Read-only paths are the resolved system paths; an absent one is skipped, any
// other failure is reported.
#[cfg(target_os = "linux")]
fn allowlist(
    repo: &Path,
    system: impl IntoIterator<Item = io::Result<std::path::PathBuf>>,
) -> io::Result<Vec<std::path::PathBuf>> {
    let mut read_only = Vec::new();
    for path in system {
        match path {
            Ok(path) => read_only.push(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let parent = repo
        .parent()
        .ok_or_else(|| io::Error::other("managed repository needs a private parent"))?;
    for path in &read_only {
        if path.is_dir() && parent.starts_with(path) {
            return Err(io::Error::other(
                "VPN state must not be inside a directory the IPFS worker can read",
            ));
        }
    }
    Ok(read_only)
}

#[cfg(target_os = "linux")]
fn enforced(ruleset: landlock::RulesetStatus, no_new_privs: bool) -> io::Result<()> {
    if ruleset != landlock::RulesetStatus::FullyEnforced || !no_new_privs {
        return Err(io::Error::other(
            "the IPFS worker sandbox was not fully enforced",
        ));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use landlock::RulesetStatus;
    use rustix::thread::{CapabilitySet, CapabilitySets};
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    fn private_root(name: &str) -> std::path::PathBuf {
        let root =
            std::env::temp_dir().join(format!("snout-sandbox-{name}-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("private root");
        root
    }

    fn drop_capabilities() {
        rustix::thread::set_no_new_privs(true).expect("no new privileges");
        rustix::thread::clear_ambient_capability_set().expect("clear ambient");
        let empty = CapabilitySet::empty();
        rustix::thread::set_capabilities(
            None,
            CapabilitySets {
                effective: empty,
                permitted: empty,
                inheritable: empty,
            },
        )
        .expect("clear capabilities");
    }

    #[test]
    fn confinement_denies_sibling_secrets_symlink_proc_and_hardlink_escapes() {
        let root = private_root("escapes");
        let repo = root.join("ipfs");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&repo)
            .expect("repository");
        let secret = root.join("group.secret");
        fs::write(&secret, b"must stay outside IPFS").expect("secret");
        symlink(&secret, repo.join("escape")).expect("symlink");
        let retained_root = root.clone();
        std::thread::spawn(move || {
            drop_capabilities();
            restrict(&repo).expect("fully enforced Landlock sandbox");
            fs::write(repo.join("own-file"), b"allowed").expect("own storage writable");
            assert_eq!(
                fs::read(repo.join("own-file")).expect("own storage readable"),
                b"allowed"
            );
            assert!(fs::read(&secret).is_err());
            assert!(fs::write(&secret, b"destroy").is_err());
            assert!(fs::read(repo.join("escape")).is_err());
            assert!(fs::read(format!("/proc/self/root{}", secret.display())).is_err());
            assert!(fs::hard_link(&secret, repo.join("hardlink")).is_err());
            assert!(fs::rename(&secret, repo.join("stolen")).is_err());
            assert!(fs::write(root.join("outside"), b"denied").is_err());
        })
        .join()
        .expect("confined worker");
        assert_eq!(
            fs::read(retained_root.join("group.secret")).expect("secret preserved"),
            b"must stay outside IPFS"
        );
        fs::remove_dir_all(retained_root).expect("cleanup");
    }

    #[test]
    fn a_single_threaded_worker_enters_its_sandbox_under_its_own_name() {
        let root = private_root("enter");
        let repo = root.join("ipfs");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&repo)
            .expect("repository");
        let tasks = root.join("tasks");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&tasks)
            .expect("tasks");
        fs::write(tasks.join("1"), b"").expect("one task");
        let parent = rustix::process::getppid().expect("parent").as_raw_pid() as u32;
        assert!(confine(&repo, parent).is_err(), "the harness has threads");
        assert!(confine(&root.join("absent"), parent).is_err());
        assert!(entered(&repo, 0, &tasks).is_err(), "another parent");
        let public = root.join("public");
        fs::DirBuilder::new()
            .mode(0o755)
            .create(&public)
            .expect("public repository");
        fs::set_permissions(&public, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("mode");
        assert!(
            entered(&public, parent, &tasks).is_err(),
            "a public repository"
        );
        let worker = repo.clone();
        std::thread::spawn(move || {
            drop_capabilities();
            entered(&worker, parent, &tasks).expect("confined");
            assert_eq!(
                fs::read("/proc/thread-self/comm").expect("comm"),
                b"snout-ipfs\n"
            );
            assert!(fs::read_dir(&tasks).is_err());
        })
        .join()
        .expect("confined worker");
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn the_kernel_limit_on_stacked_landlock_layers_is_reported_as_unenforceable() {
        let root = private_root("layers");
        let repo = root.join("ipfs");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&repo)
            .expect("repository");
        let worker = repo.clone();
        std::thread::spawn(move || {
            drop_capabilities();
            let outcomes: Vec<_> = (0..17).map(|_| restrict(&worker)).collect();
            assert!(outcomes[..16].iter().all(Result::is_ok));
            let error = outcomes[16].as_ref().expect_err("a seventeenth layer");
            assert!(error.to_string().contains("cannot enforce"), "{error}");
        })
        .join()
        .expect("confined worker");
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn worker_preconditions_are_checked_before_any_confinement() {
        assert!(attached(Err(rustix::io::Errno::INVAL), 0).is_err());
        assert!(
            attached(Ok(()), 0)
                .expect_err("unexpected parent")
                .to_string()
                .contains("supervisor exited")
        );
        let parent = rustix::process::getppid().expect("parent").as_raw_pid() as u32;
        attached(Ok(()), parent).expect("expected parent");
        assert!(single_threaded(Err(io::Error::other("no proc"))).is_err());
        let one = private_root("one-task");
        fs::write(one.join("task"), b"").expect("task");
        single_threaded(fs::read_dir(&one)).expect("exactly one task");
        fs::remove_dir_all(one).expect("cleanup");
        assert!(
            single_threaded(fs::read_dir("/proc/self/task"))
                .expect_err("test harness threads")
                .to_string()
                .contains("single-threaded")
        );
        assert!(unprivileged(Err(rustix::io::Errno::INVAL)).is_err());
        let empty = CapabilitySet::empty();
        let some = CapabilitySet::CHOWN;
        for (effective, permitted, inheritable) in [
            (some, empty, empty),
            (empty, some, empty),
            (empty, empty, some),
        ] {
            assert_eq!(
                unprivileged(Ok(CapabilitySets {
                    effective,
                    permitted,
                    inheritable,
                }))
                .expect_err("capabilities")
                .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        unprivileged(Ok(CapabilitySets {
            effective: empty,
            permitted: empty,
            inheritable: empty,
        }))
        .expect("no capabilities");
        assert!(enforced(RulesetStatus::PartiallyEnforced, true).is_err());
        assert!(enforced(RulesetStatus::FullyEnforced, false).is_err());
        enforced(RulesetStatus::FullyEnforced, true).expect("fully enforced");
    }

    #[test]
    fn the_allowlist_skips_absent_system_paths_and_keeps_vpn_state_outside_them() {
        let root = private_root("allowlist");
        let file = root.join("file");
        fs::write(&file, b"file").expect("file");
        let repo = root.join("repo");
        let other = root.join("other");
        fs::create_dir(&other).expect("unrelated directory");
        assert!(allowlist(&repo, vec![Err(io::Error::other("unreadable"))]).is_err());
        assert_eq!(
            allowlist(&repo, vec![Err(io::Error::from(io::ErrorKind::NotFound))])
                .expect("absent path skipped"),
            Vec::<std::path::PathBuf>::new()
        );
        assert_eq!(
            allowlist(&repo, vec![Ok(file.clone())]).expect("files are not parents"),
            vec![file]
        );
        assert_eq!(
            allowlist(&repo, vec![Ok(other.clone())])
                .expect("unrelated directories are not parents"),
            vec![other]
        );
        assert!(
            allowlist(&repo, vec![Ok(root.clone())])
                .expect_err("state inside an allowlisted directory")
                .to_string()
                .contains("must not be inside")
        );
        assert!(
            allowlist(Path::new("/"), Vec::new())
                .expect_err("root has no parent")
                .to_string()
                .contains("private parent")
        );
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn confinement_is_refused_before_any_restriction_when_its_preconditions_fail() {
        let root = private_root("refused");
        let repo = root.join("ipfs");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&repo)
            .expect("repository");
        let none = || {
            let empty = CapabilitySet::empty();
            Ok(CapabilitySets {
                effective: empty,
                permitted: empty,
                inheritable: empty,
            })
        };
        assert!(confined(Err(rustix::io::Errno::INVAL), &repo).is_err());
        assert!(confined(none(), &root.join("absent")).is_err());
        // Private to this account, but beneath the readable `/proc/self`.
        let proc_fd = Path::new("/proc/self/fd").canonicalize().expect("proc");
        let error = confined(none(), &proc_fd).expect_err("readable parent");
        assert!(error.to_string().contains("must not be inside"), "{error}");
        fs::remove_dir_all(root).expect("cleanup");
    }
}
