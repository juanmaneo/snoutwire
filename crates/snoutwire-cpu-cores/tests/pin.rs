// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
mod common;

use snoutwire_cpu_cores::pin_current;

use common::usable_cores;

#[test]
fn the_calling_thread_pins_to_a_usable_core_and_not_to_an_unknown_one() {
    let Some(&core) = usable_cores().first() else {
        return;
    };
    assert!(pin_current(core));
    assert!(!pin_current(1_000_000));
}
