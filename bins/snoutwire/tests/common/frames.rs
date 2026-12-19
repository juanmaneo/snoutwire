// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

// An untagged IPv4 client frame of `len` bytes, its payload from a seeded
// xorshift so that different seeds give different bytes.
pub fn client_frame(len: usize, seed: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    bytes[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xAA]);
    bytes[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 0xBB]);
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let mut state = seed | 1;
    for byte in &mut bytes[14..] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *byte = (state >> 24) as u8;
    }
    bytes
}
