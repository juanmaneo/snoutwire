// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/pq_pair.rs"]
mod pq_pair;
#[allow(dead_code)]
#[path = "common/remote.rs"]
mod remote;

use pq_pair::Pair;
use snoutwire_core::NS_PER_SEC;
use snoutwire_group::relay;
use std::time::Instant;

#[test]
#[ignore = "opt-in in-process measurement; run with --release --ignored --nocapture"]
fn measure_pq_backed_fragment_transport_and_relay_envelopes() {
    let iterations: usize = std::env::var("SNOUT_MEASURE_PACKETS").map_or(2000, |value| {
        value
            .parse()
            .expect("SNOUT_MEASURE_PACKETS must be an integer")
    });
    assert!((1..=1_000_000).contains(&iterations));
    let setup = Instant::now();
    let mut pair = Pair::connected();
    println!(
        "{}",
        serde_json::json!({
            "measurement": "in_process_setup", "elapsed_ms": setup.elapsed().as_secs_f64() * 1000.0,
            "debug_assertions": cfg!(debug_assertions), "arch": std::env::consts::ARCH,
            "scope": "two identities, Rosenpass, Noise; excludes IPFS, sockets and devices"
        })
    );
    for relayed in [false, true] {
        for ip_bytes in [64, 512, 1500] {
            let packet = remote::ipv4(
                pair.a.address(),
                pair.b.address(),
                &vec![0x59; ip_bytes - 20],
            );
            let mut times = Vec::with_capacity(iterations);
            let mut encoded_bytes = 0usize;
            let mut fragments = 0usize;
            let start = Instant::now();
            for _ in 0..iterations {
                let sent_at = Instant::now();
                let frame = pair.a.frame(&packet).expect("pool");
                pair.a.from_tun(2 * NS_PER_SEC, vec![frame]);
                let wire = pair.a.take_outbound();
                assert!(!wire.is_empty());
                fragments += wire.len();
                for (to, frame) in wire {
                    assert_eq!(to, pair.endpoint_b);
                    if relayed {
                        let envelope = relay::seal(
                            &pair.group,
                            &pair.signer_a,
                            pair.signer_b.public(),
                            1000,
                            frame.as_slice(),
                        )
                        .expect("relay envelope");
                        encoded_bytes += envelope.len();
                        let verified =
                            relay::open(&pair.group, pair.signer_b.public(), 1000, &envelope)
                                .expect("authenticated envelope");
                        pair.b.from_relay(2 * NS_PER_SEC, verified);
                    } else {
                        encoded_bytes += frame.len();
                        let received = pair.b.frame(frame.as_slice()).expect("pool");
                        pair.b
                            .from_udp(2 * NS_PER_SEC, vec![(pair.endpoint_a, received)]);
                    }
                }
                let received = pair.b.take_tun();
                assert_eq!(received.len(), 1);
                assert_eq!(received[0].as_slice(), packet);
                times.push(sent_at.elapsed().as_nanos());
            }
            let elapsed = start.elapsed().as_secs_f64();
            times.sort_unstable();
            let percentile = |percent| times[(iterations - 1) * percent / 100] as f64 / 1000.0;
            println!(
                "{}",
                serde_json::json!({
                    "measurement": if relayed { "relay_envelope" } else { "direct_fragment" },
                    "ip_bytes": ip_bytes, "packets": iterations, "fragments": fragments,
                    "elapsed_seconds": elapsed, "ip_gbps": (iterations * ip_bytes * 8) as f64 / elapsed / 1e9,
                    "fragments_per_packet": fragments as f64 / iterations as f64,
                    "encoded_bytes_per_packet": encoded_bytes as f64 / iterations as f64,
                    "encoded_to_ip_ratio": encoded_bytes as f64 / (iterations * ip_bytes) as f64,
                    "ipv4_udp_to_ip_ratio": if relayed { None } else { Some((encoded_bytes + fragments * 28) as f64 / (iterations * ip_bytes) as f64) },
                    "p50_us": percentile(50), "p95_us": percentile(95), "p99_us": percentile(99),
                    "scope": "in-process encode/decode and delivery checks; no network latency, IPFS/pubsub/base64/libp2p or device overhead"
                })
            );
        }
    }
}
