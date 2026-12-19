// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! Local names for the nodes of the group: a small DNS server on the tunnel
//! address that answers `<name>.snout` and `<name>-<key prefix>.snout`.
//!
//! The answers come only from announcements that the node verified, and each
//! address is derived from the node's key, so no server or registry is involved.
//! Names are claims: a plain name resolves only while exactly one node claims
//! it, and the form with a key prefix ties a name to a key.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};

use data_encoding::HEXLOWER;

use crate::log::Logger;

/// The domain that the resolver answers for.
pub const DOMAIN: &str = "snout";
/// The DNS port that the resolver listens on, at the tunnel address.
pub const PORT: u16 = 53;
// Names may move to another node, so answers are cached only briefly.
const TTL: u32 = 30;
// Queries answered per turn of the node loop.
const BUDGET: usize = 32;
// The hex digits of a key prefix: enough to tell nodes apart, up to the whole key.
const PREFIX_DIGITS: std::ops::RangeInclusive<usize> = 4..=64;

const QR: u16 = 0x8000;
const OPCODE: u16 = 0x7800;
const AA: u16 = 0x0400;
const RD: u16 = 0x0100;
const FORMERR: u16 = 1;
const NXDOMAIN: u16 = 3;
const NOTIMP: u16 = 4;
const REFUSED: u16 = 5;
/// The record types of IPv4 and IPv6 addresses.
pub const A: u16 = 1;
pub const AAAA: u16 = 28;
const OPT: u16 = 41;
const ANY: u16 = 255;
const IN: u16 = 1;
// The longest name on the wire, its labels and their length bytes included.
const MAX_NAME: usize = 255;
// The largest UDP payload announced to EDNS clients.
const PAYLOAD: u16 = 1232;

/// A node that a name can stand for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub public: [u8; 32],
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
}

/// The name with the key prefix that always names this node, such as `nas-3f9a.snout`.
#[must_use]
pub fn fingerprinted(name: &str, public: &[u8; 32]) -> String {
    format!(
        "{}-{}.{DOMAIN}",
        name.to_ascii_lowercase(),
        HEXLOWER.encode(&public[..2])
    )
}

/// The one entry that `label` names, or none when no node or several match.
/// `label` is lowercase: either a name, or a name, `-` and a prefix of the key in hex.
fn find<'a>(entries: &'a [Entry], label: &str) -> Option<&'a Entry> {
    let prefixed = label.rsplit_once('-').filter(|(_, digits)| {
        PREFIX_DIGITS.contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit())
    });
    let mut matching = entries.iter().filter(|entry| {
        let name = entry.name.to_ascii_lowercase();
        name == label
            || prefixed.is_some_and(|(base, digits)| {
                name == base && HEXLOWER.encode(&entry.public).starts_with(digits)
            })
    });
    let first = matching.next()?;
    matching.next().is_none().then_some(first)
}

struct Question<'a> {
    // The question as it came, which the reply repeats.
    wire: &'a [u8],
    // The name in lowercase, labels joined by dots.
    name: String,
    kind: u16,
    class: u16,
    edns: bool,
}

// The single question of a query, or none when the query is malformed.
// Compression is not allowed in a question, so a pointer is malformed too.
// The query holds at least a header.
fn question(query: &[u8]) -> Option<Question<'_>> {
    if query[4..6] != [0, 1] {
        return None;
    }
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*query.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        labels.push(String::from_utf8_lossy(query.get(at..at + len)?).to_ascii_lowercase());
        at += len;
    }
    if at - 12 > MAX_NAME {
        return None;
    }
    let fixed = query.get(at..at + 4)?;
    let end = at + 4;
    Some(Question {
        wire: &query[12..end],
        name: labels.join("."),
        kind: u16::from_be_bytes([fixed[0], fixed[1]]),
        class: u16::from_be_bytes([fixed[2], fixed[3]]),
        // An OPT record right after the question: answer with one, so that the
        // client keeps using EDNS.
        edns: query[10..12] == [0, 1] && query.get(end..end + 3) == Some(&[0, 0, 41]),
    })
}

fn header(id: [u8; 2], flags: u16, questions: u16, answers: u16, additional: u16) -> Vec<u8> {
    let mut out = id.to_vec();
    for field in [flags, questions, answers, 0, additional] {
        out.extend(field.to_be_bytes());
    }
    out
}

// A record for the name of the question, which starts at offset 12.
fn record(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0, 0x0c];
    out.extend(kind.to_be_bytes());
    out.extend(IN.to_be_bytes());
    out.extend(TTL.to_be_bytes());
    out.extend(u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend(data);
    out
}

fn respond(id: [u8; 2], flags: u16, question: &Question<'_>, entries: &[Entry]) -> Vec<u8> {
    let label = question
        .name
        .strip_suffix(DOMAIN)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|_| question.class == IN);
    let (rcode, records) = match label.map(|label| find(entries, label)) {
        None => (REFUSED, Vec::new()),
        Some(None) => (NXDOMAIN, Vec::new()),
        Some(Some(entry)) => {
            let mut records = Vec::new();
            if matches!(question.kind, A | ANY) {
                records.push(record(A, &entry.ipv4.octets()));
            }
            if matches!(question.kind, AAAA | ANY)
                && let Some(ipv6) = entry.ipv6
            {
                records.push(record(AAAA, &ipv6.octets()));
            }
            (0, records)
        }
    };
    let mut out = header(
        id,
        flags | rcode,
        1,
        u16::try_from(records.len()).unwrap_or(0),
        u16::from(question.edns),
    );
    out.extend(question.wire);
    out.extend(records.concat());
    if question.edns {
        out.push(0);
        out.extend(OPT.to_be_bytes());
        out.extend(PAYLOAD.to_be_bytes());
        out.extend([0; 6]);
    }
    out
}

/// The reply to a DNS query, or none for a packet that gets no reply: one too
/// short for a header, or a reply itself. The resolver answers only for its own
/// domain and refuses every other name, so it never forwards a query.
#[must_use]
pub fn answer(query: &[u8], entries: &[Entry]) -> Option<Vec<u8>> {
    let header_bytes = query.get(..12)?;
    let flags = u16::from_be_bytes([header_bytes[2], header_bytes[3]]);
    if flags & QR != 0 {
        return None;
    }
    let id = [header_bytes[0], header_bytes[1]];
    let flags = QR | AA | flags & (OPCODE | RD);
    Some(if flags & OPCODE != 0 {
        header(id, flags | NOTIMP, 0, 0, 0)
    } else {
        question(query).map_or_else(
            || header(id, flags | FORMERR, 0, 0, 0),
            |question| respond(id, flags, &question, entries),
        )
    })
}

/// The DNS server of the node, on a non-blocking socket.
pub struct Resolver {
    socket: UdpSocket,
    address: SocketAddr,
    own: Entry,
}

impl Resolver {
    /// Listens on `address`, answering for `own` and for the nodes of the directory.
    ///
    /// # Errors
    /// Fails when the socket cannot be bound, such as for want of the right to use port 53.
    pub fn bind(address: SocketAddr, own: Entry) -> Result<Self, String> {
        UdpSocket::bind(address)
            .and_then(|socket| {
                socket
                    .set_nonblocking(true)
                    .and_then(|()| socket.local_addr())
                    .map(|address| Self {
                        socket,
                        address,
                        own,
                    })
            })
            .map_err(|error| format!("cannot listen on {address}: {error}"))
    }

    /// The address that the resolver listens on.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Answers the queries that are waiting, up to a budget per call. The
    /// directory is read only when a query arrived.
    pub fn serve(&self, directory: &dyn Fn() -> Vec<Entry>) {
        let mut buffer = [0; 1500];
        for _ in 0..BUDGET {
            let Ok((len, from)) = self.socket.recv_from(&mut buffer) else {
                return;
            };
            let mut entries = directory();
            entries.push(self.own.clone());
            if let Some(reply) = answer(&buffer[..len], &entries) {
                let _ = self.socket.send_to(&reply, from);
            }
        }
    }
}

/// Routes `.snout` lookups on this host to the resolver at `server` through
/// systemd-resolved, for the link `tun` only. `program` is `resolvectl`. The
/// link is no default route, so no other lookup goes to the resolver. The
/// settings disappear with the link.
///
/// # Errors
/// Fails with the step that could not run or that `program` refused.
pub fn register(program: &Path, tun: &str, server: Ipv4Addr) -> Result<(), String> {
    let server = server.to_string();
    let routing = format!("~{DOMAIN}");
    let steps: [[&str; 3]; 3] = [
        ["default-route", tun, "false"],
        ["domain", tun, &routing],
        ["dns", tun, &server],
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

/// Logs how names are served, and returns the resolver when it listens.
/// `registered` is the outcome of `register`, if it was asked for.
pub fn started(
    log: &mut Logger<'_>,
    bound: Result<Resolver, String>,
    registered: Option<Result<(), String>>,
) -> Option<Resolver> {
    match &bound {
        Ok(resolver) => log.info(format_args!(
            "names: {}.{DOMAIN} and {} answer on {}",
            resolver.own.name.to_ascii_lowercase(),
            fingerprinted(&resolver.own.name, &resolver.own.public),
            resolver.address,
        )),
        Err(reason) => log.warn(format_args!("no .{DOMAIN} names: {reason}")),
    }
    match registered {
        Some(Ok(())) => log.info(format_args!(
            "systemd-resolved sends .{DOMAIN} lookups to this node"
        )),
        Some(Err(reason)) => log.warn(format_args!(
            "systemd-resolved does not send .{DOMAIN} lookups here: {reason}"
        )),
        None => {}
    }
    bound.ok()
}

/// A query with the id `id` for the records of type `kind` of `name`, for tests and tools.
#[must_use]
pub fn query(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut out = header(id.to_be_bytes(), RD, 1, 0, 0);
    for label in name.split('.') {
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend(label.as_bytes());
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend(IN.to_be_bytes());
    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::cell::Cell;

    use snoutwire_config::LogLevel;

    use super::*;

    fn key(first: u8, second: u8) -> [u8; 32] {
        let mut key = [7; 32];
        key[..2].copy_from_slice(&[first, second]);
        key
    }

    fn entry(name: &str, public: [u8; 32], last: u8, ipv6: Option<Ipv6Addr>) -> Entry {
        Entry {
            name: name.into(),
            public,
            ipv4: Ipv4Addr::new(10, 130, 0, last),
            ipv6,
        }
    }

    fn directory() -> Vec<Entry> {
        vec![
            entry(
                "node",
                key(0x3f, 0x9a),
                1,
                Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            ),
            entry("NAS", key(0xab, 0xcd), 2, None),
            entry("nas", key(0xab, 0xef), 3, None),
            entry("my-pc", key(0x12, 0x34), 4, None),
        ]
    }

    fn found(label: &str) -> Option<Ipv4Addr> {
        find(&directory(), label).map(|entry| entry.ipv4)
    }

    #[test]
    fn a_name_resolves_only_while_one_node_claims_it() {
        assert_eq!(found("node"), Some(Ipv4Addr::new(10, 130, 0, 1)));
        assert_eq!(found("my-pc"), Some(Ipv4Addr::new(10, 130, 0, 4)));
        assert_eq!(found("nas"), None, "two nodes claim it");
        assert_eq!(found("ghost"), None);
    }

    #[test]
    fn a_key_prefix_picks_the_node() {
        assert_eq!(found("nas-abcd"), Some(Ipv4Addr::new(10, 130, 0, 2)));
        assert_eq!(found("nas-abef"), Some(Ipv4Addr::new(10, 130, 0, 3)));
        assert_eq!(found("my-pc-1234"), Some(Ipv4Addr::new(10, 130, 0, 4)));
        let whole = format!("nas-{}", HEXLOWER.encode(&key(0xab, 0xcd)));
        assert_eq!(found(&whole), Some(Ipv4Addr::new(10, 130, 0, 2)));
        // Too short, not hex, too long, or the wrong key.
        assert_eq!(found("nas-abc"), None);
        assert_eq!(found("nas-abzz"), None);
        assert_eq!(found(&format!("{whole}0")), None);
        assert_eq!(found("nas-0000"), None);
        assert_eq!(found("node-abcd"), None);
    }

    #[test]
    fn the_fingerprinted_name_is_lowercase_with_two_key_bytes() {
        assert_eq!(fingerprinted("NAS", &key(0xab, 0xcd)), "nas-abcd.snout");
    }

    fn rcode(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[2], reply[3]]) & 0x000f
    }

    fn answers(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[6], reply[7]])
    }

    fn ask(name: &str, kind: u16) -> Vec<u8> {
        answer(&query(0x1234, name, kind), &directory()).expect("a reply")
    }

    #[test]
    fn an_address_query_is_answered_with_the_derived_address() {
        let reply = ask("NAS-abcd.Snout", A);
        assert_eq!(&reply[..2], [0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([reply[2], reply[3]]), QR | AA | RD);
        assert_eq!(answers(&reply), 1);
        assert_eq!(&reply[reply.len() - 4..], [10, 130, 0, 2]);
        // The question is repeated, and the answer points at it.
        let asked = query(0x1234, "NAS-abcd.Snout", A);
        assert_eq!(&reply[12..asked.len()], &asked[12..]);
        assert_eq!(&reply[asked.len()..asked.len() + 2], [0xc0, 0x0c]);
    }

    #[test]
    fn ipv6_is_answered_only_for_a_node_that_has_it() {
        let reply = ask("node.snout", AAAA);
        assert_eq!((rcode(&reply), answers(&reply)), (0, 1));
        assert_eq!(
            &reply[reply.len() - 16..],
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets()
        );
        assert_eq!(answers(&ask("node.snout", ANY)), 2);
        let reply = ask("nas-abcd.snout", AAAA);
        assert_eq!((rcode(&reply), answers(&reply)), (0, 0));
        let mail = ask("node.snout", 15);
        assert_eq!((rcode(&mail), answers(&mail)), (0, 0));
    }

    #[test]
    fn unknown_and_ambiguous_names_do_not_exist() {
        assert_eq!(rcode(&ask("nas.snout", A)), NXDOMAIN);
        assert_eq!(rcode(&ask("ghost.snout", A)), NXDOMAIN);
    }

    #[test]
    fn other_names_and_classes_are_refused() {
        assert_eq!(rcode(&ask("example.com", A)), REFUSED);
        assert_eq!(rcode(&ask("snout", A)), REFUSED);
        assert_eq!(rcode(&ask("nodesnout", A)), REFUSED);
        let mut chaos = query(1, "node.snout", A);
        let len = chaos.len();
        chaos[len - 1] = 3;
        let reply = answer(&chaos, &directory()).expect("a reply");
        assert_eq!(rcode(&reply), REFUSED);
    }

    #[test]
    fn an_edns_query_gets_an_opt_record_back() {
        let mut asked = query(1, "node.snout", A);
        asked[11] = 1;
        asked.extend([0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
        let reply = answer(&asked, &directory()).expect("a reply");
        assert_eq!(u16::from_be_bytes([reply[10], reply[11]]), 1);
        assert_eq!(
            &reply[reply.len() - 11..],
            [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]
        );
        // Another additional record is no OPT.
        let mut other = query(1, "node.snout", A);
        other[11] = 1;
        other.extend([0xc0, 0x0c, 0, 1]);
        let reply = answer(&other, &directory()).expect("a reply");
        assert_eq!(u16::from_be_bytes([reply[10], reply[11]]), 0);
    }

    #[test]
    fn replies_and_short_packets_get_no_reply() {
        assert_eq!(answer(&[0; 11], &directory()), None);
        let mut reply = query(1, "node.snout", A);
        reply[2] |= 0x80;
        assert_eq!(answer(&reply, &directory()), None);
    }

    #[test]
    fn other_operations_are_not_implemented() {
        let mut update = query(1, "node.snout", A);
        update[2] = 5 << 3;
        let reply = answer(&update, &directory()).expect("a reply");
        assert_eq!(reply.len(), 12);
        assert_eq!(rcode(&reply), NOTIMP);
    }

    fn malformed(query: &[u8]) -> bool {
        let reply = answer(query, &directory()).expect("a reply");
        reply.len() == 12 && rcode(&reply) == FORMERR
    }

    #[test]
    fn malformed_questions_are_format_errors() {
        let good = query(1, "node.snout", A);
        let mut two = good.clone();
        two[5] = 2;
        assert!(malformed(&two));
        // The name runs past the end, has no end, or is cut inside a label.
        assert!(malformed(&good[..12]));
        assert!(malformed(&good[..14]));
        assert!(malformed(&good[..good.len() - 4]));
        assert!(malformed(&good[..good.len() - 1]));
        let mut pointer = good[..12].to_vec();
        pointer.extend([0xc0, 0x0c]);
        assert!(malformed(&pointer));
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(malformed(&query(1, &long, A)));
        assert!(!malformed(&query(1, &long[2..], A)));
    }

    // A client socket that waits briefly for each reply.
    fn client() -> UdpSocket {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a client socket");
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("a timeout");
        socket
    }

    #[test]
    fn the_resolver_answers_waiting_queries_within_its_budget() {
        let own = entry("self", key(0x55, 0x66), 9, None);
        let resolver =
            Resolver::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), own).expect("listening");
        let client = client();
        let mut not_a_query = query(1, "self.snout", A);
        not_a_query[2] |= 0x80;
        client
            .send_to(&not_a_query, resolver.address())
            .expect("sent");
        for id in 0..33 {
            client
                .send_to(&query(id, "self.snout", A), resolver.address())
                .expect("sent");
        }
        let reads = Cell::new(0);
        let counted = || {
            reads.set(reads.get() + 1);
            directory()
        };
        resolver.serve(&counted);
        assert_eq!(reads.get(), BUDGET);
        resolver.serve(&counted);
        assert_eq!(reads.get(), 34);
        let mut buffer = [0; 512];
        for id in 0..33_u16 {
            let len = client.recv(&mut buffer).expect("a reply");
            assert_eq!(&buffer[..2], id.to_be_bytes());
            assert_eq!(&buffer[len - 4..len], [10, 130, 0, 9]);
        }
    }

    #[test]
    fn a_resolver_that_cannot_listen_says_where() {
        let own = entry("self", key(0x55, 0x66), 9, None);
        let error = Resolver::bind(SocketAddr::from(([192, 0, 2, 1], PORT)), own)
            .err()
            .expect("not a local address");
        assert!(
            error.starts_with("cannot listen on 192.0.2.1:53: "),
            "{error}"
        );
    }

    #[test]
    fn registration_runs_each_step_and_reports_the_one_that_fails() {
        let server = Ipv4Addr::new(10, 130, 0, 1);
        assert_eq!(register(Path::new("true"), "snout0", server), Ok(()));
        assert_eq!(
            register(Path::new("false"), "snout0", server),
            Err("`false default-route snout0 false` failed: ".into())
        );
        let error = register(Path::new("/nonexistent/resolvectl"), "snout0", server)
            .expect_err("no such program");
        assert!(
            error.starts_with("cannot run /nonexistent/resolvectl: "),
            "{error}"
        );
    }

    // The lines that the logger wrote, without their timestamps.
    fn messages(out: &[u8]) -> Vec<String> {
        String::from_utf8_lossy(out)
            .lines()
            .map(|line| {
                line.split_once(' ')
                    .map_or(line, |(_, rest)| rest)
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn the_start_of_names_is_logged() {
        let own = entry("Self", key(0x55, 0x66), 9, None);
        let resolver =
            Resolver::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), own).expect("listening");
        let address = resolver.address();
        let mut out = Vec::new();
        {
            let mut log = Logger::new(&mut out, LogLevel::Debug, "test");
            assert!(started(&mut log, Ok(resolver), Some(Ok(()))).is_some());
            assert!(
                started(
                    &mut log,
                    Err("cannot listen".into()),
                    Some(Err("no bus".into()))
                )
                .is_none()
            );
            assert!(started(&mut log, Err("cannot listen".into()), None).is_none());
        }
        assert_eq!(
            messages(&out),
            [
                format!("INFO test: names: self.snout and self-5566.snout answer on {address}"),
                "INFO test: systemd-resolved sends .snout lookups to this node".into(),
                "WARN test: no .snout names: cannot listen".into(),
                "WARN test: systemd-resolved does not send .snout lookups here: no bus".into(),
                "WARN test: no .snout names: cannot listen".into(),
            ]
        );
    }
}
