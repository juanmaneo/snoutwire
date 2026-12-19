// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::config::{
    FRAGMENT_GROUPS, FragmentConfig, HEAD_LEN, MAGIC, MAX_BUFFERED_FRAGMENTS, MAX_FRAGMENT_SIZE,
    MIN_FRAGMENT_SIZE, MIN_INPUT_LEN, OVERHEAD, PROTOCOL_VERSION, TAIL_LEN, VERSION_AT,
};
use crate::error::FragmenterError;
use crate::layout::{Fields, MAX_FRAGMENTS, complete, decode};
use snoutwire_core::{Frame, HLC_LEN, Hlc, SharedClock};
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Evicted {
    pub contradiction: usize,
    pub missing: usize,
}

#[derive(Debug, Default)]
struct Assembly {
    len: usize,
    last: Option<usize>,
    bytes: usize,
    pieces: BTreeMap<usize, (Vec<u8>, bool)>,
}

#[derive(Debug)]
pub struct Reassembler {
    config: FragmentConfig,
    clock: SharedClock,
    groups: BTreeMap<u128, Assembly>,
    oldest: VecDeque<u128>,
    buffered_bytes: usize,
    buffered_fragments: usize,
    reassembled: u64,
    evicted: Evicted,
}

impl Reassembler {
    pub fn new(config: FragmentConfig, clock: SharedClock) -> Result<Self, FragmenterError> {
        config.validate()?;
        Ok(Self::from_validated(config, clock))
    }

    // For a config that `validate` has already accepted.
    pub(crate) fn from_validated(config: FragmentConfig, clock: SharedClock) -> Self {
        Self {
            config,
            clock,
            groups: BTreeMap::new(),
            oldest: VecDeque::new(),
            buffered_bytes: 0,
            buffered_fragments: 0,
            reassembled: 0,
            evicted: Evicted::default(),
        }
    }

    #[must_use]
    pub fn reassembled(&self) -> u64 {
        self.reassembled
    }
    #[must_use]
    pub fn evicted(&self) -> Evicted {
        self.evicted
    }
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
    #[must_use]
    pub fn buffered_fragments(&self) -> usize {
        self.buffered_fragments
    }

    /// Admits one fragment. Payload bytes are copied into bounded storage, so
    /// the fragment's pool slot is released on every path, including loss.
    /// When this fragment completes its group, the rebuilt datagram is written
    /// into the same slot, which is why no second pool slot is needed.
    pub fn push(
        &mut self,
        mut fragment: Frame,
        physical_ns: u64,
    ) -> Result<Option<Frame>, FragmenterError> {
        self.evicted = Evicted::default();
        let fields = self.validate(fragment.as_slice())?;
        self.observe(fragment.as_slice(), physical_ns)?;
        match self.accept(fragment.as_slice(), fields) {
            Some(bytes) => {
                fragment.clear();
                fragment.extend_from_slice(&bytes);
                Ok(Some(fragment))
            }
            None => Ok(None),
        }
    }

    fn validate(&self, fragment: &[u8]) -> Result<Fields, FragmenterError> {
        let len = fragment.len();
        if len < HEAD_LEN {
            return Err(FragmenterError::TooSmall { len, min: HEAD_LEN });
        }
        if fragment[..2] != MAGIC {
            return Err(FragmenterError::NotFragment);
        }
        if fragment[VERSION_AT] != PROTOCOL_VERSION {
            return Err(FragmenterError::BadVersion(fragment[VERSION_AT]));
        }
        if !(MIN_FRAGMENT_SIZE..=MAX_FRAGMENT_SIZE).contains(&len) {
            return Err(FragmenterError::BadSize { len });
        }
        let fields = decode(&fragment[len - TAIL_LEN..]);
        let capacity = len - OVERHEAD;
        if fields.payload_len == 0 || usize::from(fields.payload_len) > capacity {
            return Err(FragmenterError::BadLen {
                len: fields.payload_len,
                capacity,
            });
        }
        let datagram_len = usize::from(fields.datagram_len);
        if datagram_len < MIN_INPUT_LEN {
            return Err(FragmenterError::TooSmall {
                len: datagram_len,
                min: MIN_INPUT_LEN,
            });
        }
        if datagram_len > self.config.max_datagram {
            return Err(FragmenterError::TooLarge {
                len: datagram_len,
                max: self.config.max_datagram,
            });
        }
        // Every preceding index must carry at least one byte.
        if fields.index >= MAX_FRAGMENTS
            || fields.index + usize::from(fields.payload_len) > datagram_len
        {
            return Err(FragmenterError::BadIndex(fields.index));
        }
        Ok(fields)
    }

    fn observe(&self, fragment: &[u8], physical_ns: u64) -> Result<(), FragmenterError> {
        let stamp_at = fragment.len() - HLC_LEN;
        let mut stamp = [0; HLC_LEN];
        stamp.copy_from_slice(&fragment[stamp_at..]);
        self.clock
            .try_observe(Hlc::from_be_bytes(stamp), physical_ns)
            .map(|_| ())
            .map_err(FragmenterError::RemoteClock)
    }

    fn accept(&mut self, fragment: &[u8], fields: Fields) -> Option<Vec<u8>> {
        let id = fields.frame_id;
        let payload = &fragment[HEAD_LEN..HEAD_LEN + usize::from(fields.payload_len)];
        if let Some(group) = self.groups.get(&id) {
            let duplicate = group.pieces.get(&fields.index);
            let contradicts = group.len != usize::from(fields.datagram_len)
                || group.last.is_some_and(|last| {
                    fields.index > last || (fields.is_last && fields.index != last)
                })
                || (fields.is_last
                    && group
                        .pieces
                        .keys()
                        .next_back()
                        .is_some_and(|highest| *highest > fields.index))
                || duplicate
                    .is_some_and(|(bytes, last)| bytes != payload || *last != fields.is_last)
                || (duplicate.is_none() && group.bytes + payload.len() > group.len);
            if contradicts {
                self.evicted.contradiction += self.remove(id).pieces.len() + 1;
                return None;
            }
            if duplicate.is_some() {
                return None;
            }
        }
        // FIFO by first admission, not by the sequence or last duplicate: no
        // wraparound guess and no attacker-controlled refresh of old groups.
        while let Some(oldest) = self
            .oldest
            .front()
            .copied()
            .filter(|_| self.over_budget(id))
        {
            self.evicted.missing += self.remove(oldest).pieces.len();
        }
        if !self.groups.contains_key(&id) {
            self.oldest.push_back(id);
        }
        let group = self.groups.entry(id).or_insert_with(|| Assembly {
            len: usize::from(fields.datagram_len),
            ..Assembly::default()
        });
        group
            .pieces
            .insert(fields.index, (payload.to_vec(), fields.is_last));
        group.bytes += payload.len();
        self.buffered_bytes += payload.len();
        self.buffered_fragments += 1;
        if fields.is_last {
            group.last = Some(fields.index);
        }
        if group
            .last
            .is_some_and(|last| complete(true, group.pieces.len(), last))
        {
            return self.assemble(id);
        }
        None
    }

    fn over_budget(&self, id: u128) -> bool {
        (!self.groups.contains_key(&id) && self.groups.len() >= FRAGMENT_GROUPS)
            || self.buffered_fragments >= MAX_BUFFERED_FRAGMENTS
    }

    fn assemble(&mut self, id: u128) -> Option<Vec<u8>> {
        let group = self.remove(id);
        if group.bytes != group.len {
            self.evicted.contradiction += group.pieces.len();
            return None;
        }
        let mut bytes = Vec::with_capacity(group.len);
        for (payload, _) in group.pieces.into_values() {
            bytes.extend_from_slice(&payload);
        }
        self.reassembled += 1;
        Some(bytes)
    }

    /// Callers pass only ids present in `groups`; an absent id yields an empty
    /// assembly and changes nothing.
    fn remove(&mut self, id: u128) -> Assembly {
        let group = self.groups.remove(&id).unwrap_or_default();
        self.buffered_bytes -= group.bytes;
        self.buffered_fragments -= group.pieces.len();
        self.oldest.retain(|entry| *entry != id);
        group
    }
}
