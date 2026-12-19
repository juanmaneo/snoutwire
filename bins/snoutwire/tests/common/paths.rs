// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

static NEXT_PATH: AtomicU32 = AtomicU32::new(0);

pub fn temp_dir(label: &str) -> io::Result<PathBuf> {
    let unique = NEXT_PATH.fetch_add(1, Ordering::SeqCst);
    let dir =
        std::env::temp_dir().join(format!("snoutwire-{label}-{}-{unique}", std::process::id()));
    fs::create_dir_all(&dir).map(|()| dir)
}
