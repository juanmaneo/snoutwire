// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::XtaskError;
use crate::tasks::Environment;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
}

// The owner of the checkout is who must own the files written through the
// bind mount, which is more accurate than the current user (think `sudo`).
#[cfg(unix)]
pub fn identity_of(dir: &Path) -> Result<Identity, XtaskError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::metadata(dir).map_err(|error| XtaskError::Host {
        path: dir.display().to_string(),
        reason: error.to_string(),
    })?;
    Ok(Identity {
        uid: metadata.uid(),
        gid: metadata.gid(),
    })
}

// Docker Desktop and podman machine map ownership inside their VM, so the
// identity only has to exist; the image default user is used.
#[cfg(not(unix))]
pub fn identity_of(dir: &Path) -> Result<Identity, XtaskError> {
    fs::metadata(dir).map_err(|error| XtaskError::Host {
        path: dir.display().to_string(),
        reason: error.to_string(),
    })?;
    Ok(Identity {
        uid: 1000,
        gid: 1000,
    })
}

pub fn environment(
    container_engine: Option<String>,
    image: Option<String>,
    root: PathBuf,
    interactive: bool,
) -> Result<Environment, XtaskError> {
    let identity = identity_of(&root)?;
    Ok(Environment {
        container_engine: container_engine.filter(|value| !value.is_empty()),
        image: image.filter(|value| !value.is_empty()),
        root,
        uid: identity.uid.to_string(),
        gid: identity.gid.to_string(),
        interactive,
    })
}
