// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

#[cfg(target_os = "freebsd")]
use std::io;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use std::path::Path;

use snoutwire_nic_hal::{
    cpu_sibling_lists, default_resolver_program, ensure_easy_vpn_supported, host_name,
    register_resolver, restrict_runtime,
};

#[test]
fn host_name_comes_from_the_os_adapter() {
    assert!(!host_name().expect("host name").is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn easy_vpn_preflight_accepts_linux() {
    ensure_easy_vpn_supported().expect("Linux has the Landlock worker sandbox");
}

#[cfg(target_os = "freebsd")]
#[test]
fn easy_vpn_preflight_refuses_freebsd_until_worker_confinement_is_supported() {
    let error = ensure_easy_vpn_supported().expect_err("no compatible worker sandbox");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_cpu_topology_comes_from_sysfs() {
    assert!(
        !cpu_sibling_lists(&[0])
            .expect("CPU zero topology")
            .is_empty()
    );
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_cpu_topology_keeps_each_logical_cpu_available() {
    assert_eq!(
        cpu_sibling_lists(&[1, 3]).expect("conservative CPU topology"),
        vec![(1, "1".into()), (3, "3".into())]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_program_is_resolvectl() {
    assert_eq!(
        default_resolver_program().expect("resolver program"),
        Path::new("resolvectl")
    );
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_resolver_program_is_explicitly_unsupported() {
    assert_eq!(
        default_resolver_program()
            .expect_err("systemd-resolved is Linux-only")
            .kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_resolver_registration_runs_all_steps_and_reports_failures() {
    use std::os::unix::fs::PermissionsExt;

    let root = std::env::temp_dir().join(format!("snoutwire-hal-system-{}", std::process::id()));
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
        .expect("resolver configuration");
    assert_eq!(
        std::fs::read_to_string(calls).expect("resolver calls"),
        "default-route tun0 false\ndomain tun0 ~snout\ndns tun0 127.0.0.1\n"
    );

    let refusal = root.join("refusal");
    std::fs::write(&refusal, "#!/bin/sh\necho denied >&2\nexit 1\n").expect("refusal script");
    std::fs::set_permissions(&refusal, std::fs::Permissions::from_mode(0o700))
        .expect("executable script");
    let error = register_resolver(&refusal, "tun0", std::net::Ipv4Addr::LOCALHOST)
        .expect_err("refused resolver configuration");
    assert!(error.contains("default-route tun0 false"));
    assert!(error.contains("denied"));

    let error = register_resolver(&root.join("missing"), "tun0", std::net::Ipv4Addr::LOCALHOST)
        .expect_err("missing resolver program");
    assert!(error.contains("cannot run"));
    std::fs::remove_dir_all(root).expect("temporary directory");
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_resolver_registration_is_explicitly_unsupported() {
    let error = register_resolver(
        Path::new("resolvectl"),
        "tun0",
        std::net::Ipv4Addr::LOCALHOST,
    )
    .expect_err("systemd-resolved is Linux-only");
    assert!(error.contains("only supported on Linux"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_runtime_restrictions_are_applied_on_the_calling_thread() {
    std::thread::spawn(|| restrict_runtime().expect("reduce setup privileges"))
        .join()
        .expect("restricted thread");
}

#[cfg(target_os = "freebsd")]
#[test]
fn freebsd_runtime_restrictions_fail_closed() {
    assert_eq!(
        restrict_runtime()
            .expect_err("no FreeBSD sandbox implementation")
            .kind(),
        io::ErrorKind::Unsupported
    );
}
