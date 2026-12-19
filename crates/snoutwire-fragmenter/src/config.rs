// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::error::FragmenterError;
pub use crate::layout::{
    HEAD_LEN, MAX_DATAGRAM_SIZE, MAX_FRAGMENT_SIZE, MIN_FRAGMENT_SIZE, OVERHEAD, TAIL_LEN,
};

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAGIC: [u8; 2] = *b"SF";
pub const VERSION_AT: usize = 2;
pub const MIN_INPUT_LEN: usize = 1;
pub const MIN_DATAGRAM_SIZE: usize = 64;
// Full client-frame budget, not an IP MTU (which excludes link headers).
pub const DEFAULT_DATAGRAM_SIZE: usize = 1500;
pub const FRAGMENT_GROUPS: usize = 256;
// Each fragment buffers at most `MAX_FRAGMENT_SIZE - OVERHEAD` payload bytes,
// so this fragment cap also bounds the buffered bytes.
pub const MAX_BUFFERED_FRAGMENTS: usize = 4096;
pub const FAIRWAY_TAG_LEN: usize = 8;
// Public damage-detection key, not authentication.
pub const FAIRWAY_KEY: [u64; 4] = [
    0x7269_7774_756f_6e53,
    0x2072_656e_6e69_2065,
    0x6620_2c6b_6365_6863,
    0x002e_7961_7772_6961,
];
pub const DEFAULT_PADDING: u8 = 0xAC;
const _: () = assert!(
    MAX_DATAGRAM_SIZE.div_ceil(MIN_FRAGMENT_SIZE - OVERHEAD) <= crate::layout::MAX_FRAGMENTS
);
const _: () = assert!(MAX_DATAGRAM_SIZE <= u16::MAX as usize);
const _: () = assert!(MAX_DATAGRAM_SIZE == snoutwire_core::MAX_FRAME_LEN);
const _: () = assert!(MAX_FRAGMENT_SIZE - OVERHEAD <= u8::MAX as usize);
const _: () = assert!(MAX_FRAGMENT_SIZE + FAIRWAY_TAG_LEN <= snoutwire_core::MAX_FRAME_LEN);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragmentConfig {
    pub max_datagram: usize,
    pub padding: u8,
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            max_datagram: DEFAULT_DATAGRAM_SIZE,
            padding: DEFAULT_PADDING,
        }
    }
}

impl FragmentConfig {
    pub fn validate(&self) -> Result<(), FragmenterError> {
        if !(MIN_DATAGRAM_SIZE..=MAX_DATAGRAM_SIZE).contains(&self.max_datagram) {
            return Err(FragmenterError::InvalidMaxDatagram(self.max_datagram));
        }
        Ok(())
    }
}
