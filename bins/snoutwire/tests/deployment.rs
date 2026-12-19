// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[path = "common/paths.rs"]
mod paths;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const INSTALL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../contrib/install-service.sh"
);
const CHECK: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contrib/field-check.sh");

#[test]
fn installer_stages_without_creating_identity_or_touching_live_services() {
    for script in [INSTALL, CHECK] {
        assert!(
            Command::new("sh")
                .args(["-n", script])
                .status()
                .expect("shell syntax")
                .success()
        );
    }
    let root = paths::temp_dir("deployment").expect("stage");
    let result = Command::new("sh")
        .arg(INSTALL)
        .arg("--stage")
        .arg(&root)
        .arg(env!("CARGO_BIN_EXE_snout"))
        .output()
        .expect("stage install");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&result.stdout)
            .contains("no identity, account or live service was changed")
    );
    let binary = root.join("usr/local/bin/snout");
    let unit = root.join("etc/systemd/system/snoutwire.service");
    assert_eq!(
        fs::metadata(&binary).expect("binary").permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&unit).expect("unit").permissions().mode() & 0o777,
        0o644
    );
    assert!(!root.join("etc/snoutwire").exists());
    assert_eq!(
        fs::read_dir(root.join("usr/local/bin"))
            .expect("installed binaries")
            .count(),
        1,
        "snout is the only binary: it runs its own IPFS worker"
    );
    assert!(
        Command::new(binary)
            .arg("--version")
            .status()
            .expect("installed binary")
            .success()
    );

    // Verify unit syntax/dependencies in a synthetic root, never in the host's
    // systemd manager. Stub targets replace the distribution's boot target graph.
    if Command::new("systemd-analyze")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("systemd-analyze unavailable: staged files checked, unit verification skipped");
        return;
    }
    let targets = root.join("usr/lib/systemd/system");
    fs::create_dir_all(&targets).expect("unit directory");
    for target in [
        "sysinit.target",
        "basic.target",
        "shutdown.target",
        "network-online.target",
        "multi-user.target",
    ] {
        fs::write(
            targets.join(target),
            "[Unit]\nDescription=Isolated deployment-test target\nDefaultDependencies=no\n",
        )
        .expect("target");
    }
    fs::create_dir_all(root.join("etc/snoutwire")).expect("working directory");
    let result = Command::new("systemd-analyze")
        .arg("--root")
        .arg(&root)
        .args(["verify", "--man=no", "snoutwire.service"])
        .output()
        .expect("unit verification");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn deployment_tools_refuse_invalid_arguments_before_doing_work() {
    for args in [
        vec![],
        vec!["peer.example.test"],
        vec!["10.128.0.1", "bad/name"],
    ] {
        let result = Command::new("sh")
            .arg(CHECK)
            .args(args)
            .output()
            .expect("field check refusal");
        assert_eq!(result.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&result.stdout).contains("PASS"));
    }
    let root = paths::temp_dir("deployment-invalid").expect("stage");
    let result = Command::new("sh")
        .arg(INSTALL)
        .arg("--stage")
        .arg(&root)
        .arg(root.join("missing-binary"))
        .output()
        .expect("install refusal");
    assert!(!result.status.success());
    assert!(
        !root.join("usr").exists(),
        "refuse before writing installation files"
    );
}
