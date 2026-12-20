// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#![cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "common/paths.rs"]
mod paths;
#[allow(dead_code)]
#[path = "common/wait.rs"]
mod wait;

use std::fs::{self, File};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use wait::{wait_until, wait_within};

// Set only for the child that builds the lab inside its own namespaces.
const CHILD: &str = "SNOUT_VPN_E2E_CHILD";
const TEST: &str = "two_nodes_reach_each_other_through_the_tunnel";
const NAT_TEST: &str = "two_nodes_punch_through_independent_nat_routers";
const MANAGED_TEST: &str = "two_nodes_start_their_own_ipfs_and_use_ipv4_by_default";
const RELAY_TEST: &str = "two_nodes_relay_when_tunnel_udp_is_blocked";
const ROUTED_TEST: &str = "two_nodes_rendezvous_without_mdns_over_a_shared_dht";
const FAILOVER_TEST: &str = "two_nodes_fail_over_to_relay_and_recover_the_direct_path";
const IPFS_RECOVERY_TEST: &str = "two_nodes_recover_ipfs_after_owned_daemons_are_killed";
const CIRCUIT_TEST: &str = "two_nodes_reach_each_other_when_ipfs_also_requires_a_circuit_relay";
const SNOUT: &str = env!("CARGO_BIN_EXE_snout");
const TOOLS: [&str; 4] = ["ip", "nsenter", "ping", "tcpdump"];

// The lab is the child's own network namespace: a bridge with the STUN server and,
// in some labs, an IPFS hub on its address, and one namespace per node behind a veth
// pair on that bridge.
const HUB_PORT: u16 = 4001;
const TUNNEL_PORT: u16 = 51820;
// A bootstrap peer that is never reached, for the labs where nodes meet over mDNS:
// they stay off the public IPFS network.
const NO_BOOTSTRAP: &str =
    "/ip4/127.0.0.1/tcp/9/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN";
// Each node's namespace name and the last octet of its lab address.
const NODES: [(&str, u8); 2] = [("a", 1), ("b", 2)];

// Hex of "snoutwir", the payload that `ping -p` repeats. The plaintext checks look for it.
const PATTERN_HEX: &str = "736e6f7574776972";
const PATTERN: &[u8] = b"snoutwir";
const PCAP_HEADER: usize = 24;

// A node announces when it starts and then every 10 seconds, so a node that starts
// later learns its peer within about 10 seconds. The handshake comes after that.
const UP_LIMIT: Duration = Duration::from_secs(60);

fn available() -> bool {
    let namespaces = Command::new("unshare")
        .args(["-Urmn", "sh", "-c", "mount -t tmpfs tmpfs /run"])
        .status()
        .is_ok_and(|status| status.success());
    namespaces && TOOLS.iter().all(|tool| tool_exists(tool))
}

fn snout_binary() -> std::ffi::OsString {
    std::env::var_os("SNOUT_VPN_TEST_BINARY").unwrap_or_else(|| SNOUT.into())
}

fn tool_exists(tool: &str) -> bool {
    Command::new("sh")
        .args(["-c", "command -v \"$0\""])
        .arg(tool)
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .expect("spawn the tool");
    assert!(
        status.success(),
        "`{program} {}` failed: {status}",
        args.join(" ")
    );
}

fn build_lab() {
    run("ip", &["link", "add", "br0", "type", "bridge"]);
    run("ip", &["addr", "add", "192.0.2.254/24", "dev", "br0"]);
    run("ip", &["link", "set", "br0", "up"]);
    for (name, host) in NODES {
        let bridge_end = format!("v{name}");
        let address = format!("192.0.2.{host}/24");
        run("ip", &["netns", "add", name]);
        run(
            "ip",
            &[
                "link",
                "add",
                &bridge_end,
                "type",
                "veth",
                "peer",
                "name",
                "eth0",
                "netns",
                name,
            ],
        );
        run("ip", &["link", "set", &bridge_end, "master", "br0", "up"]);
        run("ip", &["-n", name, "addr", "add", &address, "dev", "eth0"]);
        run("ip", &["-n", name, "link", "set", "eth0", "up"]);
        run("ip", &["-n", name, "link", "set", "lo", "up"]);
    }
}

fn build_nat_lab() {
    build_lab();
    for (name, host) in NODES {
        let router = format!("r{name}");
        let wan = format!("192.0.2.{host}/24");
        let lan = format!("172.16.{host}.1/24");
        let address = format!("172.16.{host}.2/24");
        let gateway = format!("172.16.{host}.1");
        // Rename the existing WAN namespace as the router and put the node
        // behind its own private subnet. No incoming port forward is installed.
        run("ip", &["netns", "add", &router]);
        run("ip", &["-n", name, "link", "set", "eth0", "netns", &router]);
        run("ip", &["-n", &router, "addr", "add", &wan, "dev", "eth0"]);
        run("ip", &["-n", &router, "link", "set", "lo", "up"]);
        run("ip", &["-n", &router, "link", "set", "eth0", "up"]);
        run(
            "ip",
            &[
                "-n", &router, "link", "add", "lan0", "type", "veth", "peer", "name", "eth0",
                "netns", name,
            ],
        );
        run("ip", &["-n", &router, "addr", "add", &lan, "dev", "lan0"]);
        run("ip", &["-n", &router, "link", "set", "lan0", "up"]);
        run("ip", &["-n", name, "addr", "add", &address, "dev", "eth0"]);
        run("ip", &["-n", name, "link", "set", "eth0", "up"]);
        run(
            "ip",
            &["-n", name, "route", "add", "default", "via", &gateway],
        );
        run(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "sysctl",
                "-q",
                "-w",
                "net.ipv4.ip_forward=1",
            ],
        );
        run(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "iptables",
                "-t",
                "nat",
                "-A",
                "POSTROUTING",
                "-o",
                "eth0",
                "-j",
                "MASQUERADE",
            ],
        );
        run(
            "ip",
            &[
                "netns",
                "exec",
                &router,
                "iptables",
                "-A",
                "FORWARD",
                "-m",
                "conntrack",
                "--ctstate",
                "ESTABLISHED,RELATED",
                "-j",
                "ACCEPT",
            ],
        );
        run(
            "ip",
            &[
                "netns", "exec", &router, "iptables", "-A", "FORWARD", "-i", "lan0", "-j", "ACCEPT",
            ],
        );
        run(
            "ip",
            &[
                "netns", "exec", &router, "iptables", "-P", "FORWARD", "DROP",
            ],
        );
        // Unsolicited packets must be dropped before conntrack confirmation,
        // not delivered to an unused router socket (which would send ICMP).
        run(
            "ip",
            &["netns", "exec", &router, "iptables", "-P", "INPUT", "DROP"],
        );
    }
}

// The test executable doubles as a bounded UDP application inside a node's
// namespace, avoiding an extra interpreter/netcat dependency in the lab.
#[test]
fn lan_udp_application() {
    let Ok(role) = std::env::var("SNOUT_LAN_ROLE") else {
        return;
    };
    let interface: Ipv4Addr = std::env::var("SNOUT_LAN_INTERFACE")
        .expect("interface")
        .parse()
        .expect("IPv4");
    let destination: Ipv4Addr = std::env::var("SNOUT_LAN_DESTINATION")
        .expect("destination")
        .parse()
        .expect("IPv4");
    let payload = b"snoutwire LAN discovery application";
    if role == "send" {
        let socket = UdpSocket::bind((interface, 0)).expect("sender");
        socket.set_broadcast(true).expect("broadcast");
        rustix::net::sockopt::set_ip_multicast_if(&socket, &interface).expect("VPN interface");
        socket
            .send_to(payload, (destination, 38977))
            .expect("send discovery");
    } else {
        assert_eq!(role, "receive");
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 38977)).expect("listener");
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("deadline");
        if destination.is_multicast() {
            socket
                .join_multicast_v4(&destination, &interface)
                .expect("join on VPN");
        }
        fs::write(
            std::env::var_os("SNOUT_LAN_READY").expect("ready path"),
            b"ready",
        )
        .expect("ready");
        let mut buffer = [0; 128];
        let (len, from) = socket
            .recv_from(&mut buffer)
            .expect("discovery arrives through TUN");
        assert_eq!(&buffer[..len], payload);
        assert_eq!(
            from.ip().to_string(),
            std::env::var("SNOUT_LAN_SOURCE").expect("source")
        );
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("short deadline");
        assert!(
            socket.recv_from(&mut buffer).is_err(),
            "no replicated loop or duplicate"
        );
    }
}

fn lan_discovery(root: &Path, source: &str, target: &str) {
    let source_ip: Ipv4Addr = source.parse().expect("source");
    let [a, b, _, _] = source_ip.octets();
    for destination in [Ipv4Addr::new(a, b, 255, 255), Ipv4Addr::new(224, 0, 0, 251)] {
        let ready = root.join(format!("lan-{destination}.ready"));
        let application = |namespace: &str, role: &str, interface: &str| {
            let mut command = Command::new("ip");
            command.args(["netns", "exec", namespace]);
            command.arg(std::env::current_exe().expect("test executable"));
            command.args(["--exact", "lan_udp_application", "--nocapture"]);
            command
                .env("SNOUT_LAN_ROLE", role)
                .env("SNOUT_LAN_INTERFACE", interface)
                .env("SNOUT_LAN_DESTINATION", destination.to_string())
                .env("SNOUT_LAN_SOURCE", source)
                .env("SNOUT_LAN_READY", &ready);
            command
        };
        let mut receiver = Processes(vec![
            application("b", "receive", target)
                .spawn()
                .expect("listener"),
        ]);
        assert!(
            wait_within(Duration::from_secs(5), || ready.exists()),
            "listener ready"
        );
        assert!(
            application("a", "send", source)
                .status()
                .expect("sender")
                .success()
        );
        let status = receiver.0[0].wait().expect("listener exits");
        receiver.0.clear();
        assert!(
            status.success(),
            "{destination} discovery must cross the VPN: {status}"
        );
    }
}

fn assert_runtime_unprivileged() {
    for name in ["a", "b"] {
        let output = Command::new("ip")
            .args(["netns", "pids", name])
            .output()
            .expect("processes");
        assert!(output.status.success());
        let pids = String::from_utf8(output.stdout).expect("PIDs");
        let mut nodes = 0;
        for pid in pids.split_whitespace() {
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).expect("process name");
            if !matches!(comm.trim(), "snout" | "snout-ipfs") {
                continue;
            }
            nodes += usize::from(comm.trim() == "snout");
            let mut checked = 0;
            for task in fs::read_dir(format!("/proc/{pid}/task")).expect("threads") {
                let status = match fs::read_to_string(task.expect("thread").path().join("status")) {
                    // A thread can end between directory enumeration and read.
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    result => result.expect("runtime thread status"),
                };
                checked += 1;
                for field in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:", "CapBnd:"] {
                    let value = status
                        .lines()
                        .find_map(|line| line.strip_prefix(field))
                        .expect("capabilities");
                    assert_eq!(value.trim(), "0000000000000000", "{comm} {pid}: {field}");
                }
                assert!(
                    status.lines().any(|line| line == "NoNewPrivs:\t1"),
                    "{comm} {pid}"
                );
            }
            assert!(checked > 0, "runtime threads checked for {comm} {pid}");
        }
        assert_eq!(nodes, 1, "one running VPN in {name}");
    }
}

fn start_stun() {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 3478)).expect("STUN port");
    std::thread::spawn(move || {
        let mut request = [0; 2048];
        loop {
            let (len, from) = socket.recv_from(&mut request).expect("STUN request");

            let SocketAddr::V4(from) = from else { continue };
            if len != 20 || request[..2] != [0, 1] {
                continue;
            }
            let mut reply = request[..20].to_vec();
            reply[..4].copy_from_slice(&[1, 1, 0, 12]);
            reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
            reply.extend_from_slice(&(from.port() ^ 0x2112).to_be_bytes());
            for (octet, mask) in from.ip().octets().into_iter().zip([0x21, 0x12, 0xa4, 0x42]) {
                reply.push(octet ^ mask);
            }
            socket.send_to(&reply, from).expect("STUN response");
        }
    });
}

fn init_node(dir: &Path, join: Option<&str>) -> String {
    let mut command = Command::new(snout_binary());
    command.arg("init").arg("--dir").arg(dir);
    if join.is_some() {
        command.args(["--join", "-"]);
    }
    let mut child = command
        .stdin(if join.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn snout init");
    if let Some(secret) = join {
        let mut input = child.stdin.take().expect("join stdin");
        writeln!(input, "{secret}").expect("protected join input");
    }
    let output = child.wait_with_output().expect("wait for snout init");
    assert!(
        output.status.success(),
        "snout init failed: {}",
        output.status
    );
    String::from_utf8(output.stdout).expect("utf-8 output")
}

// The processes of the lab. They are stopped together, at the end of the test or
// when it fails.
#[derive(Default)]
struct Processes(Vec<Child>);

impl Processes {
    fn stop(&mut self) {
        for child in &mut self.0 {
            let _ = Command::new("kill")
                .args(["-TERM", &child.id().to_string()])
                .status();
            if !wait_within(Duration::from_secs(5), || {
                child.try_wait().ok().flatten().is_some()
            }) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.0.clear();
    }
}

impl Drop for Processes {
    fn drop(&mut self) {
        self.stop();
    }
}

fn start_node(name: &str, dir: &Path, log: &Path, ipv6: bool, bootstrap: &str) -> Child {
    let stdout = File::create(log).expect("the node log");
    let stderr = stdout.try_clone().expect("the node log");
    let tun = format!("snout-{name}");
    let port = TUNNEL_PORT.to_string();
    let node = format!("node-{name}");
    let mut command = Command::new("nsenter");
    command.arg(format!("--net=/run/netns/{name}"));
    command.arg(snout_binary()).arg("up");
    if ipv6 {
        command.arg("--ipv6");
    }
    command
        .arg("--dir")
        .arg(dir)
        .args(["--tun", &tun, "--port", &port, "--bootstrap", bootstrap])
        .args(["--name", &node, "--stun", "192.0.2.254:3478", "--debug"])
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("spawn the node")
}

// Starts an IPFS hub in the lab's own namespace, and returns it with its TCP address
// on `ip`, which the nodes bootstrap from.
fn start_hub(root: &Path, ip: &str) -> (Child, String) {
    let log = root.join("hub.log");
    let child = Command::new(snout_binary())
        .arg("hub")
        .arg("--dir")
        .arg(root.join("hub"))
        .args(["--port", &HUB_PORT.to_string()])
        .stdout(File::create(&log).expect("the hub log"))
        .stderr(File::create(root.join("hub-diagnostics.log")).expect("the hub log"))
        .spawn()
        .expect("spawn the hub");
    let prefix = format!("listen /ip4/{ip}/tcp/");
    let mut address = None;
    assert!(
        wait_until(|| {
            address = read_log(&log)
                .lines()
                .find_map(|line| {
                    line.strip_prefix("listen ")
                        .filter(|_| line.starts_with(&prefix))
                })
                .map(str::to_owned);
            address.is_some()
        }),
        "the hub must listen on {ip}: {}",
        read_log(&log)
    );
    (child, address.expect("the hub address"))
}

// What the IPFS side logged, when a lab fails.
fn ipfs_logs(root: &Path) -> String {
    let mut text = String::new();
    for (name, path) in [
        ("worker a", root.join("node-a/ipfs/snoutwire.log")),
        ("worker b", root.join("node-b/ipfs/snoutwire.log")),
        ("hub", root.join("hub-diagnostics.log")),
    ] {
        text.push_str(&format!("--- {name}\n{}\n", read_log(&path)));
    }
    text
}

// Starts tcpdump on `interface`, in the namespace `netns` when there is one, and waits
// until it listens. It writes each packet as it captures it, so a kill keeps them all.
fn capture(
    netns: Option<&str>,
    interface: &str,
    filter: &[&str],
    pcap: &Path,
    log: &Path,
) -> Child {
    let stderr = File::create(log).expect("the capture log");
    let mut command = match netns {
        Some(name) => {
            let mut command = Command::new("nsenter");
            command
                .arg(format!("--net=/run/netns/{name}"))
                .arg("tcpdump");
            command
        }
        None => Command::new("tcpdump"),
    };
    let child = command
        .args(["-i", interface, "-U", "-w"])
        .arg(pcap)
        .args(filter)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn tcpdump");
    assert!(
        wait_until(|| read_log(log).contains("listening on")),
        "tcpdump must listen on {interface}: {}",
        read_log(log)
    );
    child
}

fn ping(from: &str, to: &str) {
    let output = Command::new("nsenter")
        .arg(format!("--net=/run/netns/{from}"))
        .args([
            "ping",
            "-c",
            "3",
            "-W",
            "2",
            "-M",
            "do",
            "-s",
            if to.contains(':') { "1452" } else { "1472" },
            "-p",
            PATTERN_HEX,
            to,
        ])
        .output()
        .expect("spawn ping");
    assert!(
        output.status.success(),
        "ping from node {from} to {to} failed:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn read_log(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

// The TUN address that a node logs when it starts, as in `group ...; address 10.1.2.3 on ...`.
fn tun_address(log: &str) -> Option<String> {
    let rest = log.split_once("address ")?.1;
    rest.split_whitespace().next().map(str::to_owned)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// Two nodes in their own namespaces, each with its own state, find each other over
// mDNS and bring the tunnel up. Each can ping the other through the TUN device, and
// the packets on the wire carry no plaintext.
#[test]
fn two_nodes_reach_each_other_through_the_tunnel() {
    exercise(Lab::Direct);
}

#[test]
fn two_nodes_punch_through_independent_nat_routers() {
    if !tool_exists("iptables") || !tool_exists("sysctl") {
        eprintln!("skipped: NAT lab needs iptables and sysctl");
        return;
    }
    exercise(Lab::Nat);
}

#[test]
fn two_nodes_start_their_own_ipfs_and_use_ipv4_by_default() {
    exercise(Lab::Managed);
}

#[test]
fn two_nodes_relay_when_tunnel_udp_is_blocked() {
    if !tool_exists("iptables") {
        eprintln!("skipped: relay lab needs iptables");
        return;
    }
    exercise(Lab::Relay);
}

#[test]
fn two_nodes_rendezvous_without_mdns_over_a_shared_dht() {
    if !tool_exists("iptables") || !tool_exists("sysctl") {
        eprintln!("skipped: routed lab needs iptables and sysctl");
        return;
    }
    exercise(Lab::Routed);
}

#[test]
fn two_nodes_fail_over_to_relay_and_recover_the_direct_path() {
    if !tool_exists("iptables") {
        eprintln!("skipped: failover lab needs iptables");
        return;
    }
    exercise(Lab::Failover);
}

#[test]
fn two_nodes_recover_ipfs_after_owned_daemons_are_killed() {
    if !tool_exists("iptables") {
        eprintln!("skipped: IPFS recovery lab needs iptables");
        return;
    }
    exercise(Lab::IpfsRecovery);
}

#[test]
fn two_nodes_reach_each_other_when_ipfs_also_requires_a_circuit_relay() {
    if !tool_exists("iptables") || !tool_exists("sysctl") {
        eprintln!("skipped: circuit lab needs iptables and sysctl");
        return;
    }
    exercise(Lab::Circuit);
}

#[derive(Clone, Copy)]
enum Lab {
    Direct,
    Nat,
    Managed,
    Relay,
    Routed,
    Failover,
    IpfsRecovery,
    Circuit,
}

impl Lab {
    fn test(self) -> &'static str {
        match self {
            Self::Direct => TEST,
            Self::Nat => NAT_TEST,
            Self::Managed => MANAGED_TEST,
            Self::Relay => RELAY_TEST,
            Self::Routed => ROUTED_TEST,
            Self::Failover => FAILOVER_TEST,
            Self::IpfsRecovery => IPFS_RECOVERY_TEST,
            Self::Circuit => CIRCUIT_TEST,
        }
    }
}

fn tunnel_udp_rule(operation: &str) {
    for name in ["a", "b"] {
        run(
            "ip",
            &[
                "netns", "exec", name, "iptables", operation, "INPUT", "-p", "udp", "--dport",
                "51820", "-j", "DROP",
            ],
        );
    }
}

fn exercise(lab: Lab) {
    let nat = matches!(lab, Lab::Nat);
    let ipv6 = matches!(lab, Lab::Direct | Lab::Nat);
    let circuit = matches!(lab, Lab::Circuit);
    let relay = matches!(lab, Lab::Relay | Lab::Circuit);
    let routed = matches!(lab, Lab::Routed | Lab::Circuit);
    let up_limit = if circuit {
        Duration::from_secs(180)
    } else {
        UP_LIMIT
    };
    if std::env::var_os(CHILD).is_none() {
        if !available() {
            eprintln!("skipped: needs unshare, ip, nsenter, ping and tcpdump");
            return;
        }
        let status = Command::new("unshare")
            .args([
                "-Urmn",
                "sh",
                "-c",
                "mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip link set lo up && exec \"$0\" --exact \"$1\" --include-ignored --nocapture",
            ])
            .arg(std::env::current_exe().expect("the test binary"))
            .arg(lab.test())
            .env(CHILD, "1")
            .status()
            .expect("spawn unshare");
        assert!(status.success(), "the lab must run: {status}");
        return;
    }

    if nat {
        build_nat_lab();
    } else {
        build_lab();
    }
    if relay {
        tunnel_udp_rule("-A");
    }
    if routed {
        // The WAN DHT filters documentation/private ranges. Public-looking
        // addresses exist only inside this disconnected lab, never on the host.
        run("ip", &["addr", "add", "11.0.0.254/24", "dev", "br0"]);
        for (name, host) in NODES {
            run(
                "ip",
                &[
                    "-n",
                    name,
                    "addr",
                    "add",
                    &format!("11.0.0.{host}/24"),
                    "dev",
                    "eth0",
                ],
            );
            run(
                "ip",
                &[
                    "netns",
                    "exec",
                    name,
                    "sysctl",
                    "-qw",
                    "net.ipv6.conf.all.disable_ipv6=1",
                ],
            );
            for chain in ["INPUT", "OUTPUT"] {
                run(
                    "ip",
                    &[
                        "netns", "exec", name, "iptables", "-A", chain, "-p", "udp", "--dport",
                        "5353", "-j", "DROP",
                    ],
                );
            }
        }
    }
    start_stun();

    let root = paths::temp_dir("vpn-e2e").expect("temp dir");
    let dir_a = root.join("node-a");
    let dir_b = root.join("node-b");
    let out_a = init_node(&dir_a, None);
    let secret = out_a
        .lines()
        .find_map(|line| line.strip_prefix("group secret: "))
        .expect("init prints the group secret")
        .to_owned();
    let out_b = init_node(&dir_b, Some(&secret));
    assert!(out_b.contains("joined group"), "node b must join the group");
    let mut processes = Processes::default();
    // Nodes behind NAT routers, or without mDNS, meet through a hub: the only
    // bootstrap peer, which serves the DHT and forwards the topics its peers join.
    let bootstrap = if nat || routed {
        let (hub, address) = start_hub(&root, if nat { "192.0.2.254" } else { "11.0.0.254" });
        processes.0.push(hub);
        address
    } else {
        NO_BOOTSTRAP.to_owned()
    };
    if circuit {
        for (name, other) in [("a", "2"), ("b", "1")] {
            // Only replies to outbound connections are admitted. Neither AutoNAT
            // probes nor a peer can open an inbound connection, and the nodes cannot
            // dial each other: they connect through a circuit of the hub.
            run(
                "ip",
                &[
                    "netns",
                    "exec",
                    name,
                    "iptables",
                    "-A",
                    "INPUT",
                    "-i",
                    "eth0",
                    "-m",
                    "conntrack",
                    "!",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "DROP",
                ],
            );
            for prefix in ["192.0.2", "11.0.0"] {
                run(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        name,
                        "iptables",
                        "-A",
                        "OUTPUT",
                        "-d",
                        &format!("{prefix}.{other}"),
                        "-j",
                        "DROP",
                    ],
                );
            }
        }
    }

    let log_a = root.join("node-a.log");
    let log_b = root.join("node-b.log");
    processes.0.push(capture(
        None,
        "va",
        &["udp"],
        &root.join("startup.pcap"),
        &root.join("startup.log"),
    ));
    processes
        .0
        .push(start_node("a", &dir_a, &log_a, ipv6, &bootstrap));
    let child_b = processes.0.len();
    processes
        .0
        .push(start_node("b", &dir_b, &log_b, ipv6, &bootstrap));

    assert!(
        wait_within(up_limit, || read_log(&log_a).contains("UDP 51820")
            && read_log(&log_b).contains("UDP 51820")),
        "both nodes must start:\n{}\n{}",
        read_log(&log_a),
        read_log(&log_b)
    );
    if routed {
        let connected = wait_within(up_limit, || {
            read_log(&log_a).contains("IPFS provider rendezvous connected")
                && read_log(&log_b).contains("IPFS provider rendezvous connected")
        });
        assert!(
            connected,
            "both nodes must dial a provider through DHT rendezvous:\n{}\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b),
            ipfs_logs(&root)
        );
    }
    let address_a = tun_address(&read_log(&log_a)).expect("node a logs its address");
    let address_b = tun_address(&read_log(&log_b)).expect("node b logs its address");
    let via_a = if relay {
        format!("{address_a}:0")
    } else {
        format!("192.0.2.1:{TUNNEL_PORT}")
    };
    let via_b = if relay {
        format!("{address_b}:0")
    } else {
        format!("192.0.2.2:{TUNNEL_PORT}")
    };
    let up_a = format!(
        "peer node-a ({address_a}) is UP via {}",
        if routed { "" } else { &via_a }
    );
    let up_b = format!(
        "peer node-b ({address_b}) is UP via {}",
        if routed { "" } else { &via_b }
    );
    let up = wait_within(up_limit, || {
        read_log(&log_a).contains(&up_b) && read_log(&log_b).contains(&up_a)
    });
    if !up {
        eprintln!("{}", ipfs_logs(&root));
        run(
            "tcpdump",
            &[
                "-nn",
                "-r",
                root.join("startup.pcap").to_str().expect("path"),
            ],
        );
        if nat {
            for name in ["a", "b"] {
                run(
                    "ip",
                    &[
                        "netns", "exec", name, "iptables", "-I", "OUTPUT", "-p", "tcp", "--dport",
                        "4001", "-j", "DROP",
                    ],
                );
            }
            for (name, address) in [("a", &address_b), ("b", &address_a)] {
                let output = Command::new("nsenter")
                    .arg(format!("--net=/run/netns/{name}"))
                    .args([
                        "ping",
                        "-c",
                        "1",
                        "-W",
                        "2",
                        "-M",
                        "do",
                        "-s",
                        "1472",
                        "-p",
                        PATTERN_HEX,
                        address,
                    ])
                    .output()
                    .expect("direct path diagnostic");
                eprintln!(
                    "{name} direct path diagnostic: {}\n{}{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            for (name, _) in NODES {
                run(
                    "ip",
                    &[
                        "netns",
                        "exec",
                        &format!("r{name}"),
                        "iptables",
                        "-nvL",
                        "FORWARD",
                    ],
                );
            }
        }
    }
    assert!(
        up,
        "the tunnel must come up:\n{}\n{}",
        read_log(&log_a),
        read_log(&log_b)
    );

    assert_runtime_unprivileged();
    if circuit {
        // The firewall leaves the rendezvous above no path but a circuit: each
        // worker holds a reservation on the hub.
        for (name, dir) in [("a", &dir_a), ("b", &dir_b)] {
            let log = read_log(&dir.join("ipfs/snoutwire.log"));
            assert!(
                log.contains("reserved /ip4/") && log.contains("/p2p-circuit"),
                "worker {name} must reserve a circuit:\n{log}"
            );
        }
    }

    let wire = root.join("wire.pcap");
    let tun = root.join("tun.pcap");
    processes.0.push(capture(
        None,
        "va",
        if relay {
            &["tcp", "or", "udp"]
        } else {
            &["udp", "port", "51820"]
        },
        &wire,
        &root.join("wire.log"),
    ));
    processes.0.push(capture(
        Some("a"),
        "snout-a",
        &[],
        &tun,
        &root.join("tun.log"),
    ));

    ping("a", &address_b);
    ping("b", &address_a);
    if matches!(lab, Lab::Direct) {
        let report = Command::new("ip")
            .args([
                "netns",
                "exec",
                "a",
                "sh",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../contrib/field-check.sh"),
                &address_b,
                "snout-a",
            ])
            .env("SNOUT_BIN", snout_binary())
            .output()
            .expect("field check");
        assert!(
            report.status.success(),
            "field check failed:\n{}\n{}",
            String::from_utf8_lossy(&report.stdout),
            String::from_utf8_lossy(&report.stderr)
        );
        assert!(String::from_utf8_lossy(&report.stdout).contains("PASS: full-size IPv4 ICMP"));
        fs::write(root.join("field-report.txt"), report.stdout).expect("field report");
    }
    if matches!(lab, Lab::Direct | Lab::Managed | Lab::Relay) {
        lan_discovery(&root, &address_a, &address_b);
    }
    let ipv6_address = |path: &Path| {
        read_log(path)
            .split_once("IPv6 ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .map(str::to_owned)
    };
    let v6_a = ipv6_address(&log_a);
    let v6_b = ipv6_address(&log_b);
    if !ipv6 {
        assert!(v6_a.is_none() && v6_b.is_none(), "IPv6 is opt-in");
        for name in ["a", "b"] {
            let output = Command::new("ip")
                .args([
                    "-n",
                    name,
                    "-6",
                    "addr",
                    "show",
                    "dev",
                    &format!("snout-{name}"),
                ])
                .output()
                .expect("addresses");
            assert!(!String::from_utf8_lossy(&output.stdout).contains("inet6"));
        }
    } else {
        ping("a", v6_b.as_deref().expect("IPv6 configured"));
        ping("b", v6_a.as_deref().expect("IPv6 configured"));
    }
    if matches!(lab, Lab::Managed) {
        let sessions = read_log(&log_a)
            .matches("session with node-b installed")
            .count();
        processes.0[child_b].kill().expect("crash VPN node b");
        processes.0[child_b].wait().expect("reap crashed VPN");
        assert!(
            wait_within(Duration::from_secs(10), || {
                let output = Command::new("ip")
                    .args(["netns", "pids", "b"])
                    .output()
                    .expect("processes");
                String::from_utf8_lossy(&output.stdout)
                    .split_whitespace()
                    .all(|pid| {
                        let comm =
                            fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                        comm.trim() != "snout-ipfs"
                            || fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(
                                |status| {
                                    status.lines().any(|line| {
                                        line.starts_with("State:") && line.contains("Z (zombie)")
                                    })
                                },
                            )
                    })
            }),
            "the IPFS worker must not outlive its killed VPN supervisor"
        );
        processes.0[child_b] = start_node("b", &dir_b, &log_b, ipv6, &bootstrap);
        let reconnected = wait_within(UP_LIMIT, || {
            read_log(&log_b).contains(&up_a)
                && read_log(&log_a)
                    .matches("session with node-b installed")
                    .count()
                    > sessions
        });
        assert!(
            reconnected,
            "saved state must restart after SIGKILL without an orphaned worker lock:\n{}\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b),
            ipfs_logs(&root)
        );
        assert_runtime_unprivileged();
        ping("a", &address_b);
        ping("b", &address_a);
    }
    if matches!(lab, Lab::IpfsRecovery) {
        tunnel_udp_rule("-A");
        for name in ["a", "b"] {
            let output = Command::new("ip")
                .args(["netns", "pids", name])
                .output()
                .expect("namespace processes");
            assert!(output.status.success());
            let pids = String::from_utf8(output.stdout).expect("PIDs");
            let children: Vec<_> = pids
                .split_whitespace()
                .filter(|pid| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .is_ok_and(|name| name.trim() == "snout-ipfs")
                })
                .collect();
            assert_eq!(children.len(), 1, "one IPFS worker in namespace {name}");
            run("kill", &["-KILL", children[0]]);
        }
        assert!(
            wait_within(UP_LIMIT, || read_log(&log_a)
                .contains("managed IPFS restarted")
                && read_log(&log_b).contains("managed IPFS restarted")),
            "both nodes must restart their IPFS worker without exiting:\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b)
        );
        assert!(
            wait_within(UP_LIMIT, || read_log(&log_a).contains(&format!(
                "session with node-b installed via {address_b}:0"
            )) && read_log(&log_b).contains(&format!(
                "session with node-a installed via {address_a}:0"
            ))),
            "discovery and relay must reconnect to the restarted worker and carry relay sessions:\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b)
        );
        ping("a", &address_b);
        ping("b", &address_a);
    }
    if matches!(lab, Lab::Failover) {
        tunnel_udp_rule("-A");
        // Require a new relay session, not a stale UP log or a ping on the old path.
        assert!(
            wait_within(UP_LIMIT, || {
                read_log(&log_a)
                    .contains(&format!("session with node-b installed via {address_b}:0"))
                    && read_log(&log_b)
                        .contains(&format!("session with node-a installed via {address_a}:0"))
            }),
            "a live direct path must fail over automatically:\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b)
        );
        ping("a", &address_b);
        ping("b", &address_a);
        tunnel_udp_rule("-D");
        // A restored underlay must be rediscovered without waiting for a key expiry.
        let mut direct = Processes::default();
        let recovered = root.join("recovered-direct.pcap");
        direct.0.push(capture(
            None,
            "va",
            &["udp", "port", "51820"],
            &recovered,
            &root.join("recovered-direct.log"),
        ));
        assert!(
            wait_within(Duration::from_secs(25), || {
                // Heartbeat request and echo on the direct path produce traffic in both directions.
                let output = Command::new("tcpdump")
                    .args(["-nn", "-r"])
                    .arg(&recovered)
                    .output()
                    .expect("read capture");
                let text = String::from_utf8_lossy(&output.stdout);
                text.contains("192.0.2.1.51820 > 192.0.2.2.51820")
                    && text.contains("192.0.2.2.51820 > 192.0.2.1.51820")
            }),
            "the direct path must be probed and recovered within 25 seconds"
        );
        direct.stop();
        // Block IPFS transport to ensure subsequent pings no longer depend on relay.
        for name in ["a", "b"] {
            for protocol in ["tcp", "udp"] {
                run(
                    "ip",
                    &[
                        "netns", "exec", name, "iptables", "-A", "OUTPUT", "-p", protocol, "!",
                        "--dport", "51820", "-j", "DROP",
                    ],
                );
            }
        }
        ping("a", &address_b);
        ping("b", &address_a);
    }
    if nat {
        processes.0[child_b].kill().expect("stop node b");
        processes.0[child_b].wait().expect("reap node b");
        let down = format!("peer node-b ({address_b}) is DOWN");
        assert!(
            wait_within(Duration::from_secs(45), || read_log(&log_a).contains(&down)),
            "node a must detect the silent peer:\n{}",
            read_log(&log_a)
        );
        let sessions = read_log(&log_a)
            .matches("session with node-b installed")
            .count();
        processes
            .0
            .push(start_node("b", &dir_b, &log_b, ipv6, &bootstrap));
        assert!(
            wait_within(UP_LIMIT, || read_log(&log_b).contains(&up_a)
                && read_log(&log_a)
                    .matches("session with node-b installed")
                    .count()
                    > sessions),
            "saved identity must reconnect after restart:\n{}\n{}",
            read_log(&log_a),
            read_log(&log_b)
        );
        ping("a", &address_b);
        ping("b", &address_a);
        ping("a", v6_b.as_deref().expect("IPv6 configured"));
        ping("b", v6_a.as_deref().expect("IPv6 configured"));
    }
    processes.stop();
    for name in ["a", "b"] {
        let output = Command::new("ip")
            .args(["netns", "pids", name])
            .output()
            .expect("namespace processes");
        assert!(output.status.success());
        assert!(
            output.stdout.is_empty(),
            "shutdown must reap node, capture and managed child in {name}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            !Command::new("ip")
                .args(["-n", name, "link", "show", "dev", &format!("snout-{name}")])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("TUN cleanup")
                .success(),
            "shutdown must release the TUN device in {name}"
        );
    }

    let wire_bytes = fs::read(&wire).expect("the wire capture");
    assert!(
        wire_bytes.len() > PCAP_HEADER,
        "the tunnel carried no packets"
    );
    assert!(
        !contains(&wire_bytes, PATTERN),
        "the plaintext ping is on the wire"
    );
    let tun_bytes = fs::read(&tun).expect("the TUN capture");
    assert!(
        contains(&tun_bytes, PATTERN),
        "the TUN capture shows no plaintext ping, so the wire check proves nothing"
    );
}
