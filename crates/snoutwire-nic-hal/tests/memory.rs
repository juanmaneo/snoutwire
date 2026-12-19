// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
use snoutwire_nic_hal::{DatagramEndpoint, MemoryPort};
use std::io::ErrorKind;

fn packets(seed: u8, count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| vec![seed.wrapping_add(i as u8); 20 + i])
        .collect()
}

fn receive_one(port: &mut MemoryPort) -> Vec<u8> {
    let mut buffer = [0u8; 2048];
    let len = port.receive(&mut buffer).expect("a datagram is pending");
    buffer[..len].to_vec()
}

#[test]
fn pair_carries_datagrams_in_both_directions_in_order() {
    let (mut a, mut b) = MemoryPort::pair(8);
    let a_to_b = packets(1, 3);
    let b_to_a = packets(2, 2);
    for packet in &a_to_b {
        a.send(packet).expect("room in the queue");
    }
    for packet in &b_to_a {
        b.send(packet).expect("room in the queue");
    }
    for packet in &a_to_b {
        assert_eq!(&receive_one(&mut b), packet);
    }
    for packet in &b_to_a {
        assert_eq!(&receive_one(&mut a), packet);
    }
    let mut buffer = [0u8; 8];
    assert_eq!(
        a.receive(&mut buffer).expect_err("nothing pending").kind(),
        ErrorKind::WouldBlock
    );
}

#[test]
fn receive_into_a_small_buffer_is_invalid_data() {
    let (mut a, mut b) = MemoryPort::pair(2);
    a.send(&[7; 40]).expect("room in the queue");
    let mut small = [0u8; 39];
    let error = b.receive(&mut small).expect_err("buffer is too small");
    assert_eq!(error.kind(), ErrorKind::InvalidData);
}

#[test]
fn send_rejects_oversized_and_full_queues() {
    let (mut a, _b) = MemoryPort::pair(1);
    let error = a.send(&vec![0; 65536]).expect_err("over 65535 bytes");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    a.send(&[1]).expect("first datagram fits");
    let error = a.send(&[2]).expect_err("the queue is full");
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
}

#[test]
fn zero_capacity_still_carries_one_datagram() {
    let (mut a, mut b) = MemoryPort::pair(0);
    a.send(&[9]).expect("one slot");
    assert_eq!(
        a.send(&[8]).expect_err("full").kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(receive_one(&mut b), vec![9]);
}

#[test]
fn handle_injects_on_receive_side_and_drains_sent_datagrams() {
    let (mut a, _b) = MemoryPort::pair(3);
    let handle = a.handle();
    let injected = packets(3, 3);
    for packet in &injected {
        handle.inject(packet).expect("room in the queue");
    }
    let error = handle.inject([0]).expect_err("the queue is full");
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert_eq!(handle.rx_pending(), 3);
    for packet in &injected {
        assert_eq!(&receive_one(&mut a), packet);
    }
    assert_eq!(handle.rx_pending(), 0);

    let sent = packets(4, 2);
    for packet in &sent {
        a.send(packet).expect("room in the queue");
    }
    assert_eq!(handle.drain(), sent);
    assert!(handle.drain().is_empty());

    let clone = handle.clone();
    clone.inject([5]).expect("shared queue has room");
    assert_eq!(handle.rx_pending(), 1);
}

#[test]
fn inject_rejects_oversized_datagrams() {
    let (a, _b) = MemoryPort::pair(1);
    let error = a.handle().inject(vec![0; 65536]).expect_err("too large");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn handle_is_usable_from_another_thread() {
    let (mut a, _b) = MemoryPort::pair(16);
    let handle = a.handle();
    let sent = packets(5, 4);
    let feed = sent.clone();
    std::thread::spawn(move || feed.iter().try_for_each(|p| handle.inject(p)))
        .join()
        .expect("the feeder completes")
        .expect("room in the queue");
    for packet in &sent {
        assert_eq!(&receive_one(&mut a), packet);
    }
}

#[test]
fn debug_output_names_the_types() {
    let (port, _b) = MemoryPort::pair(1);
    assert!(format!("{port:?}").starts_with("MemoryPort"));
    assert!(format!("{:?}", port.handle()).starts_with("MemoryHandle"));
}
