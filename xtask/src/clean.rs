// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::XtaskError;
use crate::exec::{Invocation, Runner};
use crate::tasks::CREUSOT_PROOFS;

pub const PROFILE_EXTENSION: &str = "profraw";
// Build outputs belong to `cargo clean`; version-control data never holds
// coverage profiles.
const SKIPPED: [&str; 2] = ["target", ".git"];
// Creusot proof records and prover cache are separate from Cargo's build
// output, which always lives in the workspace-level `target/` directory.
const CREUSOT_OUTPUTS: [&str; 2] = ["verif", ".why3find"];

pub fn clean(runner: &mut dyn Runner, root: &Path, all: bool) -> Result<(), XtaskError> {
    if all {
        runner.run(&Invocation::new("cargo", ["clean"]))?;
        for output in CREUSOT_OUTPUTS {
            let path = root.join(CREUSOT_PROOFS).join(output);
            if path.is_dir() {
                runner.remove_dir(&path)?;
            }
        }
    }
    let mut profiles = Vec::new();
    collect(root, Path::new(""), &mut profiles)?;
    for profile in &profiles {
        runner.remove_file(&root.join(profile))?;
    }
    runner.note(&format!("coverage profiles removed: {}", profiles.len()))
}

fn collect(root: &Path, relative: &Path, profiles: &mut Vec<PathBuf>) -> Result<(), XtaskError> {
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
            collect(root, &child, profiles)?;
        } else if is_file
            && child
                .extension()
                .is_some_and(|ext| ext == PROFILE_EXTENSION)
        {
            profiles.push(child);
        }
    }
    Ok(())
}
