// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/paths.rs"]
mod paths;

#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use snoutwire::vpn::{Up, init, up, up_with_host};
use snoutwire::{AppError, Signals};

// A bootstrap peer on the loopback, which the worker never dials: the tests stay
// off the public IPFS network.
const BOOTSTRAP: &str = "/ip4/127.0.0.1/tcp/9/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN";

// Set only for the child that runs the node inside its own namespaces.
#[cfg(target_os = "linux")]
const CHILD: &str = "SNOUT_VPN_NAMESPACE_CHILD";
#[cfg(target_os = "linux")]
const NAMESPACE_TEST: &str = "up_runs_the_node_in_a_namespace";
#[cfg(target_os = "linux")]
const FAILURES_TEST: &str = "up_reports_each_failure_after_device_setup_in_a_namespace";
#[cfg(target_os = "linux")]
const CRASH_TEST: &str = "up_gives_up_on_a_managed_ipfs_that_cannot_be_restarted";

#[cfg(target_os = "linux")]
fn namespaces_available() -> bool {
    Command::new("unshare")
        .args(["-Urn", "true"])
        .status()
        .is_ok_and(|status| status.success())
}

// A state directory with a new identity and group secret.
#[cfg(target_os = "linux")]
fn state_in(label: &str) -> PathBuf {
    let dir = paths::temp_dir(label).expect("temp dir").join("state");
    init(&dir, None, &mut Vec::new()).expect("init writes the state");
    dir
}

// The real `snout` runs the IPFS worker; the test binary cannot stand in for it.
fn options(dir: PathBuf, tun: &str, port: u16) -> Up {
    Up {
        dir,
        tun: tun.into(),
        port,
        bootstrap: vec![BOOTSTRAP.parse().expect("a multiaddress")],
        worker: Some(env!("CARGO_BIN_EXE_snout").into()),
        endpoints: Vec::new(),
        stun: None,
        ipv6: false,
        name: Some("node".into()),
        debug: false,
        resolved: None,
    }
}

// Asks the resolver at `address` for the IPv4 address of `name` until it answers.
#[cfg(target_os = "linux")]
fn lookup(address: Ipv4Addr, name: &str) -> Vec<u8> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a client socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("a timeout");
    let query = snoutwire::vpn::names::query(7, name, snoutwire::vpn::names::A);
    let mut buffer = [0; 512];
    let mut reply = None;
    wait_within(Duration::from_secs(60), || {
        let _ = socket.send_to(&query, (address, 53));
        reply = socket
            .recv(&mut buffer)
            .ok()
            .map(|len| buffer[..len].to_vec());
        reply.is_some()
    });
    reply.unwrap_or_default()
}

#[cfg(target_os = "linux")]
#[test]
fn up_refuses_a_second_instance_before_starting_ipfs() {
    let dir = state_in("up-locked");
    let guard = snoutwire::vpn::state::lock(&dir).expect("running identity");
    let error = up(
        &options(dir.clone(), "unused", 0),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("an identity cannot run twice");
    assert!(error.to_string().contains("already running"));
    assert!(
        !dir.join("ipfs").exists(),
        "refuse before the IPFS worker starts"
    );
    drop(guard);
    drop(snoutwire::vpn::state::lock(&dir).expect("identity can restart"));
}

#[cfg(target_os = "linux")]
#[test]
fn up_fails_closed_on_an_invalid_revocation_policy() {
    let dir = state_in("up-policy");
    std::fs::write(dir.join("revoked.keys"), "not a public key").expect("policy");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(
        dir.join("revoked.keys"),
        std::fs::Permissions::from_mode(0o600),
    )
    .expect("private policy");
    let error = up(
        &options(dir, "unused", 0),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("policy must be valid before starting");
    assert!(error.to_string().contains("64 hexadecimal"));
}

#[cfg(target_os = "linux")]
#[test]
fn up_explains_a_missing_state_directory() {
    let dir = paths::temp_dir("up-missing")
        .expect("temp dir")
        .join("absent");
    let error = up(
        &options(dir, "snout-up-a", 0),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("the state is missing");
    assert!(error.to_string().contains("run `snout init` first"));
}

#[cfg(target_os = "linux")]
#[test]
fn up_explains_a_missing_rosenpass_identity() {
    let dir = state_in("up-rosenpass");
    std::fs::remove_file(dir.join("rosenpass.secret")).expect("remove the key");
    let error = up(
        &options(dir, "snout-up-pq", 0),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("the post-quantum identity is missing");
    let text = error.to_string();
    assert!(
        text.contains("rosenpass.secret") && text.contains("run `snout init` first"),
        "{text}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn up_refuses_a_name_longer_than_an_announcement_carries() {
    let mut options = options(state_in("up-name"), "snout-up-b", 0);
    options.name = Some("n".repeat(65));
    let error =
        up(&options, &Signals::default(), &mut Vec::new()).expect_err("the name is refused");
    assert!(
        error
            .to_string()
            .contains("the name is longer than 64 bytes")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn up_stops_when_the_host_name_cannot_be_read() {
    let mut options = options(state_in("up-host"), "snout-up-host", 0);
    options.name = None;
    let error = up_with_host(&options, &Signals::default(), &mut Vec::new(), || {
        Err(AppError::vpn("cannot read the host name: no proc"))
    })
    .expect_err("the node needs a name");
    assert!(error.to_string().contains("cannot read the host name"));
}

#[cfg(target_os = "linux")]
#[test]
fn up_explains_a_tun_device_it_cannot_create() {
    let error = up(
        &options(state_in("up-tun"), "snout-tun-name-too-long", 0),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("the device name is too long");
    assert!(
        error
            .to_string()
            .contains("cannot create the TUN device snout-tun-name-too-long")
    );
}

#[cfg(target_os = "freebsd")]
#[test]
fn up_fails_closed_before_reading_state_until_worker_confinement_is_supported() {
    let options = options(PathBuf::from("/missing/snoutwire-state"), "tun0", 0);
    let error = up_with_host(&options, &Signals::default(), &mut Vec::new(), || {
        Err(AppError::vpn("host function must not run"))
    })
    .expect_err("FreeBSD easy VPN needs a confined worker");
    assert!(error.to_string().contains("worker sandbox"));
}

// The node runs for real only inside fresh user and network namespaces, where the TUN
// device can be created. The test runs again there, as its own child process.
#[cfg(target_os = "linux")]
#[test]
fn up_runs_the_node_in_a_namespace() {
    if std::env::var_os(CHILD).is_none() {
        if !namespaces_available() {
            return;
        }
        let status = Command::new("unshare")
            .args([
                "-Urn",
                "sh",
                "-c",
                "ip link set lo up && exec \"$0\" --exact \"$1\" --nocapture",
            ])
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(NAMESPACE_TEST)
            .env(CHILD, "1")
            .status()
            .expect("spawn unshare");
        assert!(
            status.success(),
            "the node must run in its namespace: {status}"
        );
        return;
    }
    let dir = state_in("up-namespace");
    snoutwire::vpn::state::revoke(&dir, &"ab".repeat(32), &mut Vec::new()).expect("policy");

    // A port that another socket holds is refused, after the TUN device is created.
    let occupied = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("a free port");
    let port = occupied.local_addr().expect("the address").port();
    let error = up(
        &options(dir.clone(), "snout-up-test", port),
        &Signals::default(),
        &mut Vec::new(),
    )
    .expect_err("the port is taken");
    assert!(error.to_string().contains("cannot bind UDP port"));
    drop(occupied);

    // With a stop request the node starts and stops at once, under the host name.
    let stopped = Signals::default();
    stopped.stop.store(true, Ordering::Relaxed);
    let mut quiet = options(dir.clone(), "snout-up-test", 0);
    quiet.name = None;
    quiet.stun = Some(SocketAddr::from(([127, 0, 0, 1], 3478)));
    let mut out = Vec::new();
    thread::scope(|scope| {
        scope
            .spawn(|| up(&quiet, &stopped, &mut out))
            .join()
            .expect("node thread")
    })
    .expect("the node starts and stops");
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.contains("UDP") && text.contains("stopped"), "{text}");

    // With debug logging, the node runs with its discovery threads for a while. It
    // answers for its name, and a stand-in for resolvectl routes `.snout` to it.
    let mut identity = Vec::new();
    snoutwire::vpn::state::identity(&dir, &mut identity).expect("the identity");
    let address: Ipv4Addr = String::from_utf8_lossy(&identity)
        .lines()
        .find_map(|line| line.strip_prefix("address: "))
        .expect("the address")
        .parse()
        .expect("an IPv4 address");
    let calls = dir.join("resolvectl.calls");
    let resolvectl = dir.join("resolvectl");
    std::fs::write(
        &resolvectl,
        format!("#!/bin/sh\necho \"$@\" >> '{}'\n", calls.display()),
    )
    .expect("the resolvectl script");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&resolvectl, std::fs::Permissions::from_mode(0o700))
            .expect("an executable script");
    }
    let signals = Signals::default();
    let stop = Arc::clone(&signals.stop);
    let watcher = thread::spawn(move || {
        let started = Instant::now();
        let reply = lookup(address, "node.snout");
        thread::sleep(Duration::from_secs(3).saturating_sub(started.elapsed()));
        stop.store(true, Ordering::Relaxed);
        reply
    });
    let mut debug = options(dir.clone(), "snout-up-test", 0);
    debug.debug = true;
    debug.resolved = Some(resolvectl);
    let mut out = Vec::new();
    thread::scope(|scope| {
        scope
            .spawn(|| up(&debug, &signals, &mut out))
            .join()
            .expect("node thread")
    })
    .expect("the node runs and stops");
    let reply = watcher.join().expect("the watcher ends");
    let text = String::from_utf8_lossy(&out).into_owned();
    assert!(text.contains("stopped"), "{text}");
    assert!(
        text.contains("names: node.snout and node-")
            && text.contains(&format!("answer on {address}:53"))
            && text.contains("systemd-resolved sends .snout lookups to this node"),
        "{text}"
    );
    assert!(reply.len() > 16, "the resolver answers: {reply:?}\n{text}");
    assert_eq!(reply[3] & 0x0f, 0, "no error");
    assert_eq!(&reply[6..8], [0, 1], "one answer");
    assert_eq!(&reply[reply.len() - 4..], address.octets());
    assert_eq!(
        std::fs::read_to_string(&calls).expect("resolvectl ran"),
        format!(
            "default-route snout-up-test false\ndomain snout-up-test ~snout\ndns snout-up-test {address}\n"
        )
    );
}

// Each `up` runs in a thread of its own, as the privilege drop is per thread.
#[cfg(target_os = "linux")]
fn up_error(options: &Up) -> String {
    thread::scope(|scope| {
        scope
            .spawn(|| up(options, &Signals::default(), &mut Vec::new()))
            .join()
            .expect("node thread")
    })
    .expect_err("the node does not start")
    .to_string()
}

// The failures that come after the TUN device exists need the namespaces too; the
// mount namespace is for hiding `/proc` from the node.
#[cfg(target_os = "linux")]
#[test]
fn up_reports_each_failure_after_device_setup_in_a_namespace() {
    if std::env::var_os(CHILD).is_none() {
        if !namespaces_available() {
            return;
        }
        let status = Command::new("unshare")
            .args([
                "-Urnm",
                "sh",
                "-c",
                "ip link set lo up && exec \"$0\" --exact \"$1\" --nocapture",
            ])
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(FAILURES_TEST)
            .env(CHILD, "1")
            .status()
            .expect("spawn unshare");
        assert!(
            status.success(),
            "the failures must be reported in the namespace: {status}"
        );
        return;
    }
    let dir = state_in("up-failures");

    // A worker that exits before it is ready.
    let mut exits = options(dir.clone(), "snout-up-fail", 0);
    exits.worker = Some("/bin/false".into());
    let error = up_error(&exits);
    assert!(
        error.contains("the IPFS worker stopped") && error.contains("snoutwire.log"),
        "{error}"
    );

    // A worker that reports ready and then exits cannot store the Rosenpass key.
    let script = dir.join("ready-then-exit");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '\\000\\000\\000\\016@\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001p'\n",
    )
    .expect("the worker script");
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .expect("an executable worker");
    }
    let mut quits = options(dir.clone(), "snout-up-fail", 0);
    quits.worker = Some(script);
    let error = up_error(&quits);
    assert!(error.contains("IPFS worker"), "{error}");

    // With the no-root bit locked off, the privilege drop cannot set it.
    let locked = options(dir.clone(), "snout-up-fail", 0);
    let error = thread::scope(|scope| {
        scope
            .spawn(|| {
                rustix::thread::set_capabilities_secure_bits(
                    rustix::thread::CapabilitiesSecureBits::NO_ROOT_LOCKED,
                )
                .expect("lock the no-root bit");
                up(&locked, &Signals::default(), &mut Vec::new())
            })
            .join()
            .expect("node thread")
    })
    .expect_err("the privileges cannot be dropped")
    .to_string();
    assert!(
        error.contains("cannot drop VPN setup privileges"),
        "{error}"
    );

    // The worker cannot use a repository path that is a file.
    std::fs::remove_dir_all(dir.join("ipfs")).expect("remove the repository");
    std::fs::write(dir.join("ipfs"), b"").expect("a file where the repository goes");
    let error = up_error(&options(dir.clone(), "snout-up-fail", 0));
    assert!(error.contains("File exists"), "{error}");
    std::fs::remove_file(dir.join("ipfs")).expect("remove the file");

    // Without `/proc` the node cannot find its own executable for the worker.
    let status = Command::new("mount")
        .args(["-t", "tmpfs", "none", "/proc"])
        .status()
        .expect("mount");
    assert!(status.success(), "hiding /proc: {status}");
    let mut current = options(dir, "snout-up-fail", 0);
    current.worker = None;
    let error = up_error(&current);
    assert!(
        error.contains("/proc/self/exe"),
        "the executable is not found: {error}"
    );
}

#[cfg(target_os = "linux")]
fn wait_within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    done()
}

#[cfg(target_os = "linux")]
#[test]
fn up_gives_up_on_a_managed_ipfs_that_cannot_be_restarted() {
    if std::env::var_os(CHILD).is_none() {
        if !namespaces_available() {
            return;
        }
        let status = Command::new("unshare")
            .args([
                "-Urn",
                "sh",
                "-c",
                "ip link set lo up && exec \"$0\" --exact \"$1\" --nocapture",
            ])
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(CRASH_TEST)
            .env(CHILD, "1")
            .status()
            .expect("spawn unshare");
        assert!(
            status.success(),
            "the node must give up in its namespace: {status}"
        );
        return;
    }
    let dir = state_in("up-crash");
    let log_path = dir.join("node.log");
    let log = std::fs::File::create(&log_path).expect("the node log");
    let errors = log.try_clone().expect("the node log");
    let mut node = Command::new(env!("CARGO_BIN_EXE_snout"))
        .arg("up")
        .arg("--dir")
        .arg(&dir)
        .args([
            "--tun",
            "snout-crash",
            "--port",
            "0",
            "--bootstrap",
            BOOTSTRAP,
        ])
        .args(["--name", "node"])
        .stdin(std::process::Stdio::null())
        .stdout(log)
        .stderr(errors)
        .spawn()
        .expect("spawn the node");
    let read_log = || std::fs::read_to_string(&log_path).unwrap_or_default();
    // The node announces its UDP port once its worker is ready.
    assert!(
        wait_within(Duration::from_secs(60), || read_log().contains("UDP")),
        "the node starts with its own worker:\n{}\n{}",
        read_log(),
        std::fs::read_to_string(dir.join("ipfs/snoutwire.log")).unwrap_or_default()
    );
    let children = Command::new("pgrep")
        .args(["-x", "snout-ipfs", "-P", &node.id().to_string()])
        .output()
        .expect("the node's children");
    let worker = String::from_utf8_lossy(&children.stdout)
        .split_whitespace()
        .next()
        .expect("the node owns a worker named snout-ipfs")
        .to_owned();
    // A repository that is no longer private cannot be restarted into.
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.join("ipfs"), std::fs::Permissions::from_mode(0o755))
        .expect("expose the repository");
    let killed = Command::new("kill")
        .args(["-KILL", &worker])
        .status()
        .expect("kill");
    assert!(killed.success(), "the worker is killed: {killed}");
    let exited = wait_within(Duration::from_secs(60), || {
        node.try_wait().expect("poll the node").is_some()
    });
    if !exited {
        let _ = node.kill();
        let _ = node.wait();
    }
    let text = read_log();
    assert!(exited, "the node gives up after five restarts:\n{text}");
    assert!(
        text.contains("restarting managed IPFS")
            && text.contains("managed IPFS crashed repeatedly"),
        "{text}"
    );
}
