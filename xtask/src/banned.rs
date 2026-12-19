// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::Path;

use crate::error::XtaskError;

// Build outputs and version-control data are not sources; `Cargo.lock`,
// `coverage`, `lcov.info` and the goals and prover cache Creusot generates
// (`verif`, `.why3find`) embed paths of the machine that produced them.
const SKIPPED: [&str; 7] = [
    "target",
    ".git",
    "Cargo.lock",
    "coverage",
    "lcov.info",
    "verif",
    ".why3find",
];

// Each word is assembled from two halves so that this file does not contain
// what it hunts: the same grep that contributors run must stay empty here.
fn banned_words() -> Vec<String> {
    [
        ("leg", "acy"),
        ("n", "af"),
        ("men", "tos"),
        ("mi", "nts"),
        ("mc", "kay"),
        ("qui", "ncy"),
    ]
    .iter()
    .map(|(head, tail)| format!("{head}{tail}"))
    .collect()
}

pub fn check(root: &Path) -> Result<(), XtaskError> {
    let words = banned_words();
    let mut hits = Vec::new();
    walk(root, Path::new(""), &words, &mut hits)?;
    if hits.is_empty() {
        Ok(())
    } else {
        Err(XtaskError::BannedWords { hits })
    }
}

fn walk(
    root: &Path,
    relative: &Path,
    words: &[String],
    hits: &mut Vec<String>,
) -> Result<(), XtaskError> {
    let failure = |error: std::io::Error| XtaskError::ReadFile {
        path: relative.display().to_string(),
        reason: error.to_string(),
    };
    let mut entries = Vec::new();
    for entry in fs::read_dir(root.join(relative)).map_err(failure)? {
        let entry = entry.map_err(failure)?;
        let kind = entry.file_type().map_err(failure)?;
        entries.push((entry.file_name(), kind.is_dir(), kind.is_file()));
    }
    // Sorted so that the report order does not depend on the file system.
    entries.sort();
    for (name, is_dir, is_file) in entries {
        if SKIPPED.contains(&name.to_string_lossy().as_ref()) {
            continue;
        }
        let child = relative.join(&name);
        if is_dir {
            walk(root, &child, words, hits)?;
        } else if is_file {
            scan(root, &child, words, hits)?;
        }
    }
    Ok(())
}

fn scan(
    root: &Path,
    relative: &Path,
    words: &[String],
    hits: &mut Vec<String>,
) -> Result<(), XtaskError> {
    let bytes = fs::read(root.join(relative)).map_err(|error| XtaskError::ReadFile {
        path: relative.display().to_string(),
        reason: error.to_string(),
    })?;
    // A NUL byte marks binary content (images, archives), as for `grep -I`.
    if bytes.contains(&0) {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&bytes);
    for (index, line) in text.lines().enumerate() {
        let lowered = line.to_lowercase();
        if words.iter().any(|word| lowered.contains(word.as_str())) {
            hits.push(format!("{}:{}", relative.display(), index + 1));
        }
    }
    Ok(())
}
