// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

pub(super) fn directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || !owned(&metadata) {
        return Err(io::Error::other(format!(
            "{} must be a private directory owned by this account, not a symlink",
            path.display()
        )));
    }
    Ok(())
}

fn owned(metadata: &fs::Metadata) -> bool {
    metadata.permissions().mode() & 0o077 == 0
        && metadata.uid() == rustix::process::geteuid().as_raw()
}

fn check_file(metadata: &fs::Metadata, path: &Path) -> io::Result<()> {
    if !metadata.is_file() || !owned(metadata) || metadata.nlink() != 1 {
        return Err(io::Error::other(format!(
            "{} must be a private, singly linked regular file owned by this account",
            path.display()
        )));
    }
    Ok(())
}

/// Check before creating/replacing a path. Opens validate the actual descriptor too.
pub(super) fn regular(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => check_file(&metadata, path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Callers truncate only after this descriptor has passed validation.
pub(super) fn open(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    let file = options
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    file.metadata()
        .and_then(|metadata| check_file(&metadata, path))
        .map(|()| file)
}

pub(super) fn read(path: &Path, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    read_bounded(path, open(path, OpenOptions::new().read(true))?, limit)
}

fn read_bounded(path: &Path, file: File, limit: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds its {limit}-byte limit", path.display()),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn bounded_reads_and_opens_refuse_public_linked_and_nonregular_files() {
        let root = std::env::temp_dir().join(format!("snout-ipfs-private-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("directory");
        directory(&root).expect("private directory");
        let path = root.join("file");
        let mut file = open(&path, OpenOptions::new().write(true).create_new(true)).expect("file");
        use std::io::Write;
        file.write_all(b"1234").expect("write");
        assert_eq!(&*read(&path, 4).expect("bounded read"), b"1234");
        assert!(read(&path, 3).is_err());
        let write_only = open(&path, OpenOptions::new().write(true)).expect("writable");
        assert!(read_bounded(&path, write_only, 4).is_err());
        regular(&path).expect("regular");
        regular(&root.join("missing")).expect("not yet created");
        assert!(directory(&root.join("missing")).is_err());
        assert!(read(&root.join("missing"), 4).is_err());
        assert!(regular(&path.join("child")).is_err());
        assert!(directory(&path).is_err());
        assert!(open(&root, OpenOptions::new().read(true)).is_err());
        assert!(regular(&root).is_err());
        let link = root.join("symlink");
        symlink(&path, &link).expect("symlink");
        assert!(directory(&link).is_err());
        assert!(regular(&link).is_err());
        assert!(read(&link, 4).is_err());
        fs::hard_link(&path, root.join("hardlink")).expect("hardlink");
        assert!(regular(&path).is_err());
        assert!(read(&path, 4).is_err());
        let public = root.join("public");
        fs::write(&public, b"untouched").expect("public file");
        fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).expect("permissions");
        assert!(open(&public, OpenOptions::new().write(true)).is_err());
        assert!(regular(&public).is_err());
        assert_eq!(fs::read(&public).expect("preserved"), b"untouched");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("permissions");
        assert!(directory(&root).is_err());
    }
}
