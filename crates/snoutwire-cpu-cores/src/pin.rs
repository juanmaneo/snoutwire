// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use core_affinity::CoreId;

/// Pins the calling thread to `core` and reports whether the kernel accepted it.
pub fn pin_current(core: usize) -> bool {
    let id = CoreId { id: core };
    // The affinity syscall wrapper aborts the whole process on ids beyond its
    // fixed-size bitset, so only cores already in this thread's mask reach it.
    core_affinity::get_core_ids().is_some_and(|cores| cores.contains(&id))
        && core_affinity::set_for_current(id)
}
