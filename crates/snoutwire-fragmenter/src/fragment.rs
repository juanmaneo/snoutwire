// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};

use crate::config::{
    FragmentConfig, HEAD_LEN, MAGIC, MIN_INPUT_LEN, OVERHEAD, PROTOCOL_VERSION, VERSION_AT,
};
use crate::copy::copy_payload;
use crate::error::FragmenterError;
use crate::layout::{
    Fields, MAX_FRAGMENTS, TAIL_FIELDS_LEN, capacity, encode, frame_identity, next_sequence,
    regions, take,
};
use crate::sizes::Sizes;
use snoutwire_core::{Frame, SharedClock};

#[derive(Debug)]
struct Piece {
    size: usize,
    payload: usize,
}

#[derive(Debug)]
pub struct Fragmenter {
    config: FragmentConfig,
    session: u64,
    sequence: u64,
    clock: SharedClock,
    sizes: Sizes,
    plan: Vec<Piece>,
    scratch: Vec<Frame>,
}

fn random_u64() -> u64 {
    RandomState::new().build_hasher().finish()
}

impl Fragmenter {
    pub fn new(config: FragmentConfig, clock: SharedClock) -> Result<Self, FragmenterError> {
        config.validate()?;
        Ok(Self::from_validated(config, clock))
    }

    /// Sets the size seed, the session and the first sequence explicitly. The
    /// seed controls sizes only. A session must never be reused by one sender,
    /// because its frame identities would collide in the receiver's groups.
    pub fn with_identity(
        config: FragmentConfig,
        seed: u64,
        clock: SharedClock,
        session: u64,
        sequence: u64,
    ) -> Result<Self, FragmenterError> {
        config.validate()?;
        Ok(Self::from_parts(config, seed, clock, session, sequence))
    }

    // For a config that `validate` has already accepted.
    pub(crate) fn from_validated(config: FragmentConfig, clock: SharedClock) -> Self {
        Self::from_parts(config, random_u64(), clock, random_u64(), 0)
    }

    fn from_parts(
        config: FragmentConfig,
        seed: u64,
        clock: SharedClock,
        session: u64,
        sequence: u64,
    ) -> Self {
        Self {
            config,
            session,
            sequence,
            clock,
            sizes: Sizes::new(seed),
            plan: Vec::with_capacity(MAX_FRAGMENTS),
            scratch: Vec::with_capacity(MAX_FRAGMENTS),
        }
    }

    /// Fragments the datagram held by `frame`. Fragments take their pool slots
    /// from `frame` and inherit its receive time and ingress.
    pub fn fragment(
        &mut self,
        frame: &Frame,
        physical_ns: u64,
        out: &mut dyn FnMut(Frame),
    ) -> Result<usize, FragmenterError> {
        let bytes = frame.as_slice();
        self.check(bytes.len())?;
        let next_sequence =
            next_sequence(self.sequence).ok_or(FragmenterError::IdentityExhausted)?;
        // Planning must not consume the live random stream before reservation.
        let mut sizes = self.sizes.clone();
        self.plan.clear();
        let mut remaining = bytes.len();
        while remaining > 0 {
            let size = sizes.next_size();
            let payload = take(remaining, capacity(size, OVERHEAD));
            self.plan.push(Piece { size, payload });
            remaining -= payload;
        }
        self.reserve(frame)?;
        let stamps: Result<Vec<_>, _> = (0..self.plan.len())
            .map(|_| self.clock.try_now(physical_ns))
            .collect();
        let stamps = match stamps {
            Ok(stamps) => stamps,
            Err(_) => {
                self.scratch.clear();
                return Err(FragmenterError::ClockExhausted);
            }
        };
        self.sizes = sizes;
        let frame_id = frame_identity(self.session, self.sequence);
        self.sequence = next_sequence;
        let count = self.plan.len();
        for (index, (fragment, piece)) in self.scratch.iter_mut().zip(&self.plan).enumerate() {
            let room = fragment.capacity_mut();
            room[..2].copy_from_slice(&MAGIC);
            room[VERSION_AT] = PROTOCOL_VERSION;
            let region = regions(piece.size, piece.payload);
            room[region.payload_end..region.tail].fill(self.config.padding);
            let fields = Fields {
                frame_id,
                index,
                is_last: index + 1 == count,
                payload_len: piece.payload as u8,
                datagram_len: bytes.len() as u16,
            };
            room[region.tail..region.tail + TAIL_FIELDS_LEN].copy_from_slice(&encode(fields));
            room[region.stamp..piece.size].copy_from_slice(&stamps[index].to_be_bytes());
            fragment.set_len(piece.size);
        }
        let mut at = 0;
        for (fragment, piece) in self.scratch.iter_mut().zip(&self.plan) {
            copy_payload(
                &mut fragment.capacity_mut()[HEAD_LEN..HEAD_LEN + piece.payload],
                &bytes[at..at + piece.payload],
            );
            at += piece.payload;
        }
        for fragment in self.scratch.drain(..) {
            out(fragment);
        }
        Ok(count)
    }

    fn check(&self, len: usize) -> Result<(), FragmenterError> {
        if len > self.config.max_datagram {
            return Err(FragmenterError::TooLarge {
                len,
                max: self.config.max_datagram,
            });
        }
        if len < MIN_INPUT_LEN {
            return Err(FragmenterError::TooSmall {
                len,
                min: MIN_INPUT_LEN,
            });
        }
        Ok(())
    }

    fn reserve(&mut self, template: &Frame) -> Result<(), FragmenterError> {
        for _ in 0..self.plan.len() {
            match template.clone_empty() {
                Some(empty) => self.scratch.push(empty),
                None => {
                    self.scratch.clear();
                    return Err(FragmenterError::PoolExhausted);
                }
            }
        }
        Ok(())
    }
}
