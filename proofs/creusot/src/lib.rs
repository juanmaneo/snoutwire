// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// The production files are included by path, so that Creusot checks their
// contracts against the code itself. The contracts are `cfg_attr(creusot, ...)`
// attributes, and `window/spec.rs` is compiled only under `cfg(creusot)`.
#![allow(dead_code)]
// The Creusot-only modules below are the only users of `creusot-std`; this keeps
// the dependency used in plain builds, where those modules are not compiled.
use creusot_std as _;

#[cfg(not(feature = "clock-only"))]
#[path = "../../../crates/snoutwire-fragmenter/src/layout.rs"]
mod layout;
#[cfg(not(feature = "clock-only"))]
#[path = "../../../crates/snoutwire-window/src/window.rs"]
mod window;

#[cfg(creusot)]
mod clock;
#[cfg(all(creusot, not(feature = "clock-only")))]
mod groups;
#[path = "../../../crates/snoutwire-core/src/hlc.rs"]
mod hlc;
#[cfg(all(creusot, not(feature = "clock-only")))]
mod seats;
#[cfg(all(creusot, not(feature = "clock-only")))]
mod source;
#[cfg(all(creusot, not(feature = "clock-only")))]
mod theorems;
