// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_core::hlc::{HLC_LEN, Hlc};

use crate::error::HeartbeatError;

// Changes of the layout bump this; a receiver drops control messages of any other version.
pub const VERSION: u8 = 1;
pub const MESSAGE_LEN: usize = 6 + HLC_LEN;

// Layout (the sequence little-endian, the stamp big-endian as `Hlc::to_be_bytes`);
// there is no trailing check, the fairway tag of the fragment covers it:
//   offset  len  field
//        0    1  version
//        1    1  kind
//        2    4  sequence
//        6   16  hlc (physical ns in the first 8 bytes, logical in the last 8)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Probe = 1,
    Echo = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub sequence: u32,
    pub hlc: Hlc,
}

impl Message {
    #[must_use]
    pub fn encode(&self) -> [u8; MESSAGE_LEN] {
        let mut out = [0; MESSAGE_LEN];
        out[0] = VERSION;
        out[1] = self.kind as u8;
        out[2..6].copy_from_slice(&self.sequence.to_le_bytes());
        out[6..].copy_from_slice(&self.hlc.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, HeartbeatError> {
        if bytes.len() != MESSAGE_LEN {
            return Err(HeartbeatError::BadLength {
                expected: MESSAGE_LEN,
                got: bytes.len(),
            });
        }
        if bytes[0] != VERSION {
            return Err(HeartbeatError::BadVersion(bytes[0]));
        }
        let kind = match bytes[1] {
            1 => Kind::Probe,
            2 => Kind::Echo,
            other => return Err(HeartbeatError::BadKind(other)),
        };
        Hlc::try_read_at(bytes, 6)
            .map(|hlc| Self {
                kind,
                sequence: u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                hlc,
            })
            .ok_or(HeartbeatError::BadLength {
                expected: MESSAGE_LEN,
                got: bytes.len(),
            })
    }
}
