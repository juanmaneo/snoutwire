// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The state directory of a node: its identity, a static X25519 key, and the
//! group secret that admits it to a group. Both files are readable by the owner only.

use data_encoding::HEXLOWER;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

use snoutwire_group::{Group, Identity, Secret};
use snoutwire_handshake::{KEY_LEN, StaticKey};
use snoutwire_rosenpass::{ExchangeError, Keypair};

use crate::error::AppError;

const IDENTITY_FILE: &str = "identity.key";
const SECRET_FILE: &str = "group.secret";
const REVOKED_FILE: &str = "revoked.keys";
const ROSENPASS_SECRET_FILE: &str = "rosenpass.secret";
const ROSENPASS_PUBLIC_FILE: &str = "rosenpass.public";
const LOCK_FILE: &str = "node.lock";

/// Holds this identity exclusively until the returned descriptor is dropped.
/// This applies even when discovery uses an independently managed IPFS daemon.
/// The persistent file is never removed; process exit releases its advisory lock.
pub fn lock(dir: &Path) -> Result<File, AppError> {
    private_directory(dir)?;
    let path = dir.join(LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(&path)?;
    private_file(file.metadata(), &path)?;
    file.try_lock().map_err(|error| {
        AppError::vpn(format!(
            "this node identity is already running or cannot be locked: {error}"
        ))
    })?;
    Ok(file)
}

/// Reads a bounded first line so the secret need not appear in argv or history.
pub fn init_from_reader(
    dir: &Path,
    reader: &mut dyn Read,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    let mut text = Zeroizing::new(String::new());
    BufReader::new(reader.take(1025)).read_line(&mut text)?;
    if text.len() > 1024 {
        return Err(AppError::vpn(
            "secret input exceeds its 1024-byte line limit",
        ));
    }
    init(dir, Some(text.trim()), out)
}

pub fn identity(dir: &Path, out: &mut dyn Write) -> Result<(), AppError> {
    let (identity, group) = load(dir)?;
    writeln!(out, "public key: {}", HEXLOWER.encode(&identity.public()))?;
    writeln!(out, "address: {}", group.address(&identity.public()))?;
    writeln!(out, "IPv6: {}", group.address_v6(&identity.public()))?;
    Ok(())
}

pub fn parse_public(text: &str) -> Result<[u8; KEY_LEN], AppError> {
    HEXLOWER
        .decode(text.to_ascii_lowercase().as_bytes())
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| AppError::vpn("a public key must be 64 hexadecimal characters"))
}

/// Appending an already revoked key is harmless. The policy is local to this
/// node; every other node must enforce its own policy or rotate the group secret.
pub fn revoke(dir: &Path, key: &str, out: &mut dyn Write) -> Result<(), AppError> {
    let key = parse_public(key)?;
    load(dir)?;
    let canonical = HEXLOWER.encode(&key);
    let mut policy = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(dir.join(REVOKED_FILE))?;
    private_file(policy.metadata(), &dir.join(REVOKED_FILE))?;
    // The policy line and the report are plain I/O that fail alike to the caller.
    write_synced(&mut policy, format!("{canonical}\n").as_bytes()).and_then(|()| {
        writeln!(
            out,
            "revoked {canonical}; restart snout up on this node to apply"
        )
    })?;
    Ok(())
}

/// Missing means no revocations; unreadable or malformed policy fails closed.
pub fn revocations(dir: &Path) -> Result<Vec<[u8; KEY_LEN]>, AppError> {
    private_directory(dir)?;
    let path = dir.join(REVOKED_FILE);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let bytes = read_private(&path, 1024 * 1024)?;
    let text = std::str::from_utf8(&bytes).map_err(AppError::vpn)?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| parse_public(line.trim()))
        .collect()
}

/// Writes the state of a new node. Without `join` a new group secret is made and
/// printed for the other nodes; with it, the node joins the group of that secret.
pub fn init(dir: &Path, join: Option<&str>, out: &mut dyn Write) -> Result<(), AppError> {
    init_with(dir, join, out, Keypair::generate)
}

/// `init` with the post-quantum key generator supplied, so that its failure is testable.
pub fn init_with(
    dir: &Path,
    join: Option<&str>,
    out: &mut dyn Write,
    generate: fn() -> Result<Keypair, ExchangeError>,
) -> Result<(), AppError> {
    let secret = match join {
        Some(text) => Secret::parse(text).map_err(AppError::vpn)?,
        None => Secret::generate(),
    };
    let identity_path = dir.join(IDENTITY_FILE);
    let secret_path = dir.join(SECRET_FILE);
    let rosenpass_secret_path = dir.join(ROSENPASS_SECRET_FILE);
    let rosenpass_public_path = dir.join(ROSENPASS_PUBLIC_FILE);
    if [
        &identity_path,
        &secret_path,
        &rosenpass_secret_path,
        &rosenpass_public_path,
    ]
    .iter()
    .any(|path| path.exists())
    {
        return Err(AppError::vpn(format!(
            "{} already has a node identity or a group secret; refusing to overwrite state",
            dir.display()
        )));
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|error| AppError::vpn(format!("cannot create {}: {error}", dir.display())))?;
    private_directory(dir)?;
    let rosenpass = generate().map_err(AppError::vpn)?;
    let text = Zeroizing::new(secret.to_string());
    create_private(&identity_path, &StaticKey::generate().secret())?;
    let stored = Zeroizing::new(format!("{}\n", text.as_str()));
    create_private(&secret_path, stored.as_bytes())?;
    create_private(&rosenpass_secret_path, rosenpass.secret())?;
    create_private(&rosenpass_public_path, rosenpass.public())?;
    let group = Group::new(secret);
    writeln!(out, "state written to {}", dir.display())?;
    if join.is_some() {
        writeln!(out, "joined group {}", fingerprint(&group))?;
    } else {
        writeln!(out, "new group {}", fingerprint(&group))?;
        writeln!(out, "group secret: {}", text.as_str())?;
        writeln!(
            out,
            "on every other node run: snout init --join - (read the secret from protected stdin)"
        )?;
    }
    Ok(())
}

/// Reads the identity and the group that `init` wrote.
pub fn load(dir: &Path) -> Result<(StaticKey, Group), AppError> {
    let (handshake, group, _) = load_with_signer(dir)?;
    Ok((handshake, group))
}

pub fn load_with_signer(dir: &Path) -> Result<(StaticKey, Group, Identity), AppError> {
    private_directory(dir)?;
    let identity_path = dir.join(IDENTITY_FILE);
    let bytes = read_private(&identity_path, KEY_LEN)?;
    let identity: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
        AppError::vpn(format!(
            "{} is not a {KEY_LEN}-byte identity",
            identity_path.display()
        ))
    })?;
    let secret_path = dir.join(SECRET_FILE);
    let identity = Zeroizing::new(identity);
    let text = read_private(&secret_path, 1024)?;
    let text = std::str::from_utf8(&text).map_err(AppError::vpn)?;
    let secret = Secret::parse(text)
        .map_err(|error| AppError::vpn(format!("{}: {error}", secret_path.display())))?;
    let signer = Identity::from_seed(*identity);
    Ok((
        StaticKey::from_secret(signer.handshake_secret()),
        Group::new(secret),
        signer,
    ))
}

/// Reads the post-quantum Rosenpass identity that `init` wrote.
pub fn load_rosenpass(dir: &Path) -> Result<Keypair, AppError> {
    private_directory(dir)?;
    let secret_path = dir.join(ROSENPASS_SECRET_FILE);
    let public_path = dir.join(ROSENPASS_PUBLIC_FILE);
    let secret = read_private(&secret_path, snoutwire_rosenpass::SECRET_KEY_LEN)?;
    let public = read_private(&public_path, snoutwire_rosenpass::PUBLIC_KEY_LEN)?;
    Keypair::from_parts(&secret, &public)
        .map_err(|error| AppError::vpn(format!("{}: {error}", dir.display())))
}

/// Four bytes of the group's topic in hex. Two nodes that print the same
/// fingerprint share a group, and the fingerprint reveals nothing of the secret.
pub fn fingerprint(group: &Group) -> String {
    let [a, b, c, d, ..] = group.topic();
    format!("{a:02x}{b:02x}{c:02x}{d:02x}")
}

fn missing(path: &Path, error: &io::Error) -> AppError {
    AppError::vpn(format!(
        "cannot read {}: {error}; run `snout init` first",
        path.display()
    ))
}

fn private_directory(dir: &Path) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(dir).map_err(|error| missing(dir, &error))?;
    if !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AppError::vpn(format!(
            "{} must be a private directory (0700), owned by this account and not a symlink",
            dir.display()
        )));
    }
    Ok(())
}

// Takes the `stat` outcome so that its failure, which an open file does not
// produce, is checked here alone.
fn private_file(metadata: io::Result<fs::Metadata>, path: &Path) -> Result<(), AppError> {
    let metadata = metadata?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.nlink() != 1
    {
        return Err(AppError::vpn(format!(
            "{} must be a private regular file (0600) owned by this account with exactly one hard link",
            path.display()
        )));
    }
    Ok(())
}

fn read_private(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .map_err(|error| missing(path, &error))?;
    private_file(file.metadata(), path)?;
    read_bounded(path, limit, &mut file)
}

// Reads at most `limit` bytes of `source`, and refuses a longer one.
fn read_bounded(
    path: &Path,
    limit: usize,
    source: &mut dyn Read,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let mut bytes = Zeroizing::new(Vec::new());
    source.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(AppError::vpn(format!(
            "{} exceeds its {limit}-byte limit",
            path.display()
        )));
    }
    Ok(bytes)
}

fn create_private(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut file| write_synced(&mut file, bytes))
        .map_err(|error| AppError::vpn(format!("cannot write {}: {error}", path.display())))
}

fn write_synced(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the medium failed"))
        }
    }

    #[test]
    fn a_file_whose_metadata_cannot_be_read_is_not_private() {
        let error = private_file(Err(io::Error::other("no stat")), Path::new("x"))
            .expect_err("the file is refused");
        assert_eq!(error.to_string(), "i/o error: no stat");
    }

    #[test]
    fn a_read_that_fails_is_reported() {
        let error = read_bounded(Path::new("x"), 8, &mut Broken).expect_err("the read fails");
        assert_eq!(error.to_string(), "i/o error: the medium failed");
    }

    #[test]
    fn a_read_stops_at_the_limit_and_refuses_a_longer_source() {
        let fits = read_bounded(Path::new("x"), 3, &mut &b"abc"[..]).expect("three bytes fit");
        assert_eq!(fits.as_slice(), b"abc");
        let error =
            read_bounded(Path::new("x"), 2, &mut &b"abc"[..]).expect_err("three bytes do not");
        assert_eq!(error.to_string(), "vpn error: x exceeds its 2-byte limit");
    }

    #[test]
    fn only_a_private_regular_file_with_one_link_is_accepted() {
        let path = std::env::temp_dir().join(format!("snout-private-{}", std::process::id()));
        create_private(&path, b"secret").expect("a private file");
        let accepted = private_file(fs::metadata(&path), &path);
        let refused = private_file(fs::metadata("/dev/null"), Path::new("/dev/null"));
        fs::remove_file(&path).expect("the file is removed");
        accepted.expect("a private regular file is accepted");
        assert!(refused.is_err(), "a device is not a regular file");
    }

    #[test]
    fn a_write_that_fails_is_reported_before_the_sync() {
        let mut full = File::options()
            .write(true)
            .open("/dev/full")
            .expect("the full device");
        let error = write_synced(&mut full, b"x").expect_err("the device is full");
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    }
}
