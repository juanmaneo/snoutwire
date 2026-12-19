// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#![cfg(target_os = "linux")]
#[path = "common/paths.rs"]
mod paths;

use std::fs::{self, File};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TEST: &str = "up_confines_its_ipfs_worker_and_cleans_up_on_stop";
const CHILD: &str = "SNOUT_CONFINEMENT_NAMESPACE";
// A closed loopback port: the worker stays off the public IPFS network.
const NO_BOOTSTRAP: &str =
    "/ip4/127.0.0.1/tcp/9/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN";

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn available() -> bool {
    let namespaces = Command::new("unshare")
        .args(["-Urn", "true"])
        .status()
        .is_ok_and(|status| status.success());
    let ip = Command::new("ip")
        .arg("-V")
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    namespaces && ip
}

#[test]
fn up_confines_its_ipfs_worker_and_cleans_up_on_stop() {
    if std::env::var_os(CHILD).is_none() {
        if !available() {
            eprintln!("skipped: needs unshare and ip");
            return;
        }
        let status = Command::new("unshare")
            .args(["-Urn"])
            .arg(std::env::current_exe().expect("test executable"))
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .status()
            .expect("namespace");
        assert!(status.success(), "isolated startup: {status}");
        return;
    }
    assert!(
        Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .expect("loopback")
            .success()
    );
    let executable = env!("CARGO_BIN_EXE_snout");
    let root = paths::temp_dir("vpn-confinement").expect("state parent");
    let state = root.join("state");
    let init = Command::new(executable)
        .arg("init")
        .arg("--dir")
        .arg(&state)
        .env("PATH", "/no-installed-tools")
        .output()
        .expect("initialize node");
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let log = root.join("startup.log");
    let stdout = File::create(&log).expect("log");
    let stderr = stdout.try_clone().expect("log");
    let mut process = Process(
        Command::new(executable)
            .arg("up")
            .arg("--dir")
            .arg(&state)
            .args(["--bootstrap", NO_BOOTSTRAP])
            .env("PATH", "/no-installed-tools")
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("start snout"),
    );
    let started = Instant::now();
    loop {
        let text = fs::read_to_string(&log).expect("startup log");
        assert!(
            process.0.try_wait().expect("process state").is_none(),
            "snout exited: {text}"
        );
        if text.contains("UDP 51820") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(45),
            "startup deadline: {text}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let pid = process.0.id();
    let children =
        fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).expect("managed children");
    let children: Vec<_> = children.split_whitespace().collect();
    assert_eq!(children.len(), 1, "exactly one supervised worker");
    let child = children[0];
    assert_eq!(
        fs::read_to_string(format!("/proc/{child}/comm"))
            .expect("worker name")
            .trim(),
        "snout-ipfs"
    );
    let status = fs::read_to_string(format!("/proc/{child}/status")).expect("worker status");
    for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:", "CapBnd:"] {
        assert_eq!(
            status
                .lines()
                .find_map(|line| line.strip_prefix(field))
                .expect("capability")
                .trim(),
            "0000000000000000",
            "{field}"
        );
    }
    assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));

    let parent_pid = rustix::process::Pid::from_raw(pid as i32).expect("PID");
    rustix::process::kill_process(parent_pid, rustix::process::Signal::TERM).expect("normal stop");
    let started = Instant::now();
    loop {
        if let Some(status) = process.0.try_wait().expect("process state") {
            assert!(status.success(), "graceful shutdown");
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "shutdown deadline"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !std::path::Path::new(&format!("/proc/{child}/comm")).exists(),
        "no orphan worker"
    );
    assert!(
        !Command::new("ip")
            .args(["link", "show", "dev", "snout0"])
            .output()
            .expect("TUN removed")
            .status
            .success()
    );
}
