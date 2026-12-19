// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod clock;
pub mod emit;
pub mod error;
pub mod frame;
pub mod func;
pub mod hlc;
pub mod hop;
pub mod pool;
pub mod shared_clock;

pub use clock::{Clock, ManualClock, MonotonicClock, NS_PER_MS, NS_PER_SEC, NS_PER_US, WallClock};
pub use emit::{Counters, Emitter, Port, VecEmitter};
pub use error::CoreError;

pub use frame::{Frame, HEADROOM, MAX_FRAME_LEN, MIN_FRAME_LEN, SLOT_LEN};
pub use func::{
    Discard, Duplicate, Either, Func, FuncExt, Ingress, Merge, Metrics, Named, Report, Route,
    Source, Unconnected, Wire,
};
pub use hlc::{ClockExhausted, HLC_LEN, Hlc, HybridClock, MAX_REMOTE_SKEW_NS, RemoteClockError};
pub use hop::{HopRx, HopTx, hop};

pub use pool::{FramePool, PAGE_LEN};
pub use shared_clock::SharedClock;
