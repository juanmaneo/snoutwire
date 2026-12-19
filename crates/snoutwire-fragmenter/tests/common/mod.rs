// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use fairway_hash::{Key, fairway64};
use snoutwire_core::{Frame, Func, Hlc, HybridClock, Metrics, SharedClock};
use snoutwire_fragmenter::config::{
    HEAD_LEN, MAGIC, OVERHEAD, PROTOCOL_VERSION, TAIL_LEN, VERSION_AT,
};
use snoutwire_fragmenter::{FAIRWAY_KEY, FragmentConfig, Fragmenter, Reassembler, Sizes};

pub const NOW: u64 = 1_000;
pub const SESSION: u64 = 0x5e55_1011;
pub const PADDING: u8 = 0xAC;
pub const LAST: u16 = 0x8000;
pub const MIN_SIZE: usize = 128;
const STAMP_LEN: usize = 16;
const FIELDS_LEN: usize = 21;

// A small linear congruential random source for test data and shuffles.
pub struct Lcg(u64);

impl Lcg {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 32) as u32
    }

    // A value in 0..bound.
    pub fn below(&mut self, bound: usize) -> usize {
        self.next_u32() as usize % bound
    }
}

pub fn shuffle<T>(items: &mut [T], rng: &mut Lcg) {
    for i in (1..items.len()).rev() {
        items.swap(i, rng.below(i + 1));
    }
}

// Opaque client bytes of `len` bytes: the tunnel never looks inside them.
pub fn client_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = Lcg::new(seed);
    (0..len).map(|_| rng.next_u32() as u8).collect()
}

pub fn frame_of(bytes: &[u8]) -> Frame {
    Frame::from_slice(bytes).expect("the frame fits a slot")
}

pub fn default_fragmenter(seed: u64) -> Fragmenter {
    Fragmenter::with_identity(
        FragmentConfig::default(),
        seed,
        SharedClock::default(),
        SESSION,
        0,
    )
    .expect("the default config is valid")
}

pub fn default_reassembler() -> Reassembler {
    Reassembler::new(FragmentConfig::default(), SharedClock::default())
        .expect("the default config is valid")
}

// A clock whose stamp is the largest representable one: observing the stamp
// one below it leaves the clock at `u128::MAX`, so every later transition is
// refused.
pub fn exhausted_clock() -> SharedClock {
    let mut clock = HybridClock::default();
    clock
        .try_observe(Hlc::new(u64::MAX, u64::MAX - 1), 0)
        .expect("the observed stamp is representable");
    SharedClock::from(clock)
}

// The fields of a fragment written by hand from the wire format, so that a
// test can break any one of them. Sizes are the minimum, 128 bytes.
#[derive(Clone, Copy)]
pub struct Spec {
    pub size: usize,
    pub frame_id: u128,
    pub index: usize,
    pub last: bool,
    pub datagram_len: u16,
}

impl Spec {
    pub fn new(frame_id: u128, index: usize, last: bool, datagram_len: u16) -> Self {
        Self {
            size: MIN_SIZE,
            frame_id,
            index,
            last,
            datagram_len,
        }
    }
}

// Writes a fragment of `spec.size` bytes: the head, the payload, the padding,
// the tail fields and the HLC stamp `Hlc::new(NOW, 0)`. The fairway tag is
// not added.
pub fn fragment_bytes(spec: Spec, payload: &[u8]) -> Vec<u8> {
    let size = spec.size;
    assert!(
        payload.len() <= size - OVERHEAD,
        "the payload fits the fragment"
    );
    let mut bytes = vec![PADDING; size];
    bytes[..2].copy_from_slice(&MAGIC);
    bytes[VERSION_AT] = PROTOCOL_VERSION;
    bytes[HEAD_LEN..HEAD_LEN + payload.len()].copy_from_slice(payload);
    let tail = size - TAIL_LEN;
    bytes[tail..tail + 16].copy_from_slice(&spec.frame_id.to_be_bytes());
    let flag = if spec.last { LAST } else { 0 };
    bytes[tail + 16..tail + 18].copy_from_slice(&(flag | spec.index as u16).to_be_bytes());
    bytes[tail + 18] = payload.len() as u8;
    bytes[tail + 19..tail + FIELDS_LEN].copy_from_slice(&spec.datagram_len.to_be_bytes());
    restamp(&mut bytes, Hlc::new(NOW, 0));
    bytes
}

pub fn fragment(spec: Spec, payload: &[u8]) -> Frame {
    frame_of(&fragment_bytes(spec, payload))
}

pub fn restamp(bytes: &mut [u8], stamp: Hlc) {
    let at = bytes.len() - STAMP_LEN;
    bytes[at..].copy_from_slice(&stamp.to_be_bytes());
}

pub fn set_payload_len(bytes: &mut [u8], len: u8) {
    let at = bytes.len() - TAIL_LEN + 18;
    bytes[at] = len;
}

// A datagram cut by hand into 128-byte fragments, `chunk` payload bytes each,
// the last one flagged, as wire bytes that a test can copy or alter.
pub fn pieces(frame_id: u128, datagram: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    let count = datagram.len().div_ceil(chunk);
    let datagram_len = datagram.len() as u16;
    datagram
        .chunks(chunk)
        .enumerate()
        .map(|(index, piece)| {
            let spec = Spec::new(frame_id, index, index + 1 == count, datagram_len);
            fragment_bytes(spec, piece)
        })
        .collect()
}

pub fn split(frame_id: u128, datagram: &[u8], chunk: usize) -> Vec<Frame> {
    pieces(frame_id, datagram, chunk)
        .iter()
        .map(|bytes| frame_of(bytes))
        .collect()
}

// The fields of a fragment, read from its tail by the wire format.
#[derive(Debug, PartialEq, Eq)]
pub struct Tail {
    pub frame_id: u128,
    pub index: usize,
    pub last: bool,
    pub payload_len: u8,
    pub datagram_len: u16,
}

pub fn tail_of(fragment: &[u8]) -> Tail {
    let tail = fragment.len() - TAIL_LEN;
    let flag = u16::from_be_bytes([fragment[tail + 16], fragment[tail + 17]]);
    Tail {
        frame_id: u128::from_be_bytes(fragment[tail..tail + 16].try_into().expect("identity")),
        index: usize::from(flag & !LAST),
        last: (flag & LAST) != 0,
        payload_len: fragment[tail + 18],
        datagram_len: u16::from_be_bytes([fragment[tail + 19], fragment[tail + 20]]),
    }
}

pub fn payload_of(fragment: &[u8]) -> &[u8] {
    let len = usize::from(tail_of(fragment).payload_len);
    &fragment[HEAD_LEN..HEAD_LEN + len]
}

pub fn stamp_of(fragment: &[u8]) -> Hlc {
    Hlc::try_read_at(fragment, fragment.len() - STAMP_LEN).expect("fragment carries a stamp")
}

// The (size, payload) pairs a fragmenter seeded with `seed` gives a frame of
// `frame_len` bytes, derived from the size source alone.
pub fn expected_plan(seed: u64, frame_len: usize) -> Vec<(usize, usize)> {
    let mut sizes = Sizes::new(seed);
    let mut remaining = frame_len;
    let mut plan = Vec::new();
    while remaining > 0 {
        let size = sizes.next_size();
        let payload = remaining.min(size - OVERHEAD);
        plan.push((size, payload));
        remaining -= payload;
    }
    plan
}

// The fragments of one frame, in the order the fragmenter emits them.
pub fn cut_at(sender: &mut Fragmenter, frame: &Frame, physical_ns: u64) -> Vec<Frame> {
    let mut out = Vec::new();
    let count = sender
        .fragment(frame, physical_ns, &mut |fragment| out.push(fragment))
        .expect("the frame is fragmented");
    assert_eq!(count, out.len(), "the count is the number of fragments");
    out
}

pub fn cut(sender: &mut Fragmenter, frame: &Frame) -> Vec<Frame> {
    cut_at(sender, frame, NOW)
}

pub fn deliver(
    receiver: &mut Reassembler,
    fragments: impl IntoIterator<Item = Frame>,
) -> Vec<Option<Frame>> {
    fragments
        .into_iter()
        .map(|fragment| {
            receiver
                .push(fragment, NOW)
                .expect("the fragment is accepted")
        })
        .collect()
}

// Only the last push may deliver, and it delivers the datagram.
pub fn assert_delivered_last(delivered: &[Option<Frame>], datagram: &[u8]) {
    let (last, earlier) = delivered.split_last().expect("at least one push");
    assert!(
        earlier.iter().all(Option::is_none),
        "only the last push completes the datagram"
    );
    assert_eq!(last.as_ref(), Some(&frame_of(datagram)));
}

// The body with its fairway tag appended, as a link carries it.
pub fn tagged(body: &[u8]) -> Vec<u8> {
    let mut bytes = body.to_vec();
    bytes.extend_from_slice(&fairway64(Key(FAIRWAY_KEY), body).to_be_bytes());
    bytes
}

pub fn metrics_of<F: Func>(func: &F) -> Metrics {
    let mut metrics = Metrics::default();
    func.report(&mut metrics);
    metrics
}

pub fn count(metrics: &Metrics, name: &str) -> u64 {
    metrics.get(name).expect("the metric is reported")
}
