// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use snoutwire_protect::{PARALLEL_FROM, Workers};

fn doubled(items: &[u32], slots: &mut [u32]) {
    for (item, slot) in items.iter().zip(slots.iter_mut()) {
        *slot = item * 2;
    }
}

fn run_over(workers: &Workers, count: usize) -> Vec<u32> {
    let items: Vec<u32> = (0..count as u32).collect();
    let mut slots = vec![0; count];
    workers.run(&items, &mut slots, doubled);
    slots
}

fn expected(count: usize) -> Vec<u32> {
    (0..count as u32).map(|item| item * 2).collect()
}

#[test]
fn fewer_than_two_threads_run_on_the_thread_of_the_caller() {
    for threads in [0, 1] {
        assert_eq!(Workers::new(threads).count(), 1);
    }
    assert_eq!(Workers::default().count(), 1);
}

#[test]
fn a_pool_has_the_threads_that_were_asked_for() {
    assert_eq!(Workers::new(2).count(), 2);
    assert_eq!(Workers::new(3).count(), 3);
}

#[test]
fn a_burst_of_any_size_is_worked_on_in_place_with_or_without_a_pool() {
    let sizes = [
        0,
        1,
        15,
        16,
        PARALLEL_FROM - 1,
        PARALLEL_FROM,
        PARALLEL_FROM + 1,
        4 * PARALLEL_FROM + 7,
    ];
    for threads in [1, 2, 3, 8] {
        let workers = Workers::new(threads);
        for count in sizes {
            assert_eq!(
                run_over(&workers, count),
                expected(count),
                "{threads} x {count}"
            );
        }
    }
}

#[test]
fn the_shorter_of_items_and_slots_decides_how_much_is_worked_on() {
    let workers = Workers::new(2);
    let items: Vec<u32> = (0..2 * PARALLEL_FROM as u32).collect();
    let mut slots = vec![7; PARALLEL_FROM + 3];
    workers.run(&items, &mut slots, doubled);
    assert_eq!(slots[..PARALLEL_FROM + 3], expected(PARALLEL_FROM + 3)[..]);

    let mut slots = vec![7; 4 * PARALLEL_FROM];
    workers.run(&items[..5], &mut slots, doubled);
    assert_eq!(slots[..5], expected(5)[..]);
    assert!(slots[5..].iter().all(|slot| *slot == 7));
}
