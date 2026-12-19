// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]
#[allow(dead_code)]
#[path = "common/output.rs"]
mod output;
#[allow(dead_code)]
#[path = "common/paths.rs"]
mod paths;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use output::FailAfter;
use snoutwire::AppError;
use snoutwire::vpn::state::{fingerprint, init, init_with, load, load_rosenpass};
use snoutwire_group::{Group, Secret};
use snoutwire_rosenpass::{ExchangeError, PUBLIC_KEY_LEN};

// A node directory that does not exist yet, under a fresh temporary directory.
#[test]
fn stdin_join_is_bounded_and_does_not_echo_the_secret() {
    use snoutwire::vpn::state::init_from_reader;
    let secret = Secret::generate().to_string();
    let dir = fresh("stdin-join");
    let mut out = Vec::new();
    init_from_reader(
        &dir,
        &mut format!("{secret}\nignored second line").as_bytes(),
        &mut out,
    )
    .expect("join");
    assert!(!String::from_utf8_lossy(&out).contains(&secret));
    assert_eq!(
        load(&dir).expect("state").1.topic(),
        Group::new(Secret::parse(&secret).expect("secret")).topic()
    );
    for input in [
        String::new(),
        "X".repeat(4096),
        format!("{secret}{}", " ".repeat(4096)),
    ] {
        assert!(
            init_from_reader(
                &fresh("stdin-invalid"),
                &mut input.as_bytes(),
                &mut Vec::new()
            )
            .is_err()
        );
    }
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("reader failed"))
        }
    }
    assert!(init_from_reader(&fresh("stdin-failed"), &mut Broken, &mut Vec::new()).is_err());
    let existing = fresh("stdin-existing");
    init(&existing, None, &mut Vec::new()).expect("init");
    assert!(init_from_reader(&existing, &mut secret.as_bytes(), &mut Vec::new()).is_err());
}

#[test]
fn an_identity_has_one_live_owner_and_its_lock_never_follows_links() {
    use snoutwire::vpn::state::lock;
    let dir = fresh("state-lock");
    assert!(lock(&dir).is_err());
    init(&dir, None, &mut Vec::new()).expect("init");
    let guard = lock(&dir).expect("first owner");
    assert_eq!(mode(&dir.join("node.lock")), 0o600);
    assert!(lock(&dir).is_err(), "one identity must not run twice");
    drop(guard);
    drop(lock(&dir).expect("a stopped instance releases the identity"));
    let alias = dir.parent().expect("parent").join("lock-alias");
    fs::hard_link(dir.join("node.lock"), &alias).expect("hard link");
    assert!(lock(&dir).is_err());

    let linked = fresh("state-lock-symlink");
    init(&linked, None, &mut Vec::new()).expect("init");
    let before = fs::read(linked.join("group.secret")).expect("secret");
    symlink(linked.join("group.secret"), linked.join("node.lock")).expect("symlink");
    assert!(lock(&linked).is_err());
    assert_eq!(
        fs::read(linked.join("group.secret")).expect("preserved"),
        before
    );
}

#[test]
fn hard_linked_secrets_keys_and_policy_are_refused_without_modifying_the_alias() {
    use snoutwire::vpn::state::{revocations, revoke};
    for name in [
        "identity.key",
        "group.secret",
        "rosenpass.secret",
        "rosenpass.public",
        "revoked.keys",
    ] {
        let dir = fresh("state-hardlink");
        init(&dir, None, &mut Vec::new()).expect("init");
        revoke(&dir, &"ab".repeat(32), &mut Vec::new()).expect("policy");
        let path = dir.join(name);
        let before = fs::read(&path).expect("original");
        let alias = dir.parent().expect("parent").join("alias");
        fs::hard_link(&path, &alias).expect("hard link");
        match name {
            "rosenpass.secret" | "rosenpass.public" => assert!(load_rosenpass(&dir).is_err()),
            "revoked.keys" => {
                assert!(revocations(&dir).is_err());
                assert!(revoke(&dir, &"cd".repeat(32), &mut Vec::new()).is_err());
            }
            _ => assert!(load(&dir).is_err()),
        }
        assert_eq!(fs::read(alias).expect("untouched alias"), before);
    }
}

#[test]
fn identity_and_revocation_policy_never_print_secrets_and_fail_closed() {
    use snoutwire::vpn::state::{identity, parse_public, revocations, revoke};
    let dir = fresh("revoke");
    assert!(identity(&dir, &mut Vec::new()).is_err());
    assert!(revoke(&dir, &"ab".repeat(32), &mut Vec::new()).is_err());
    init(&dir, None, &mut Vec::new()).expect("init");
    let (local, _) = load(&dir).expect("state");
    let mut out = Vec::new();
    identity(&dir, &mut out).expect("identity");
    let text = String::from_utf8(out).expect("text");
    assert!(text.contains(&data_encoding::HEXLOWER.encode(&local.public())));
    assert!(!text.contains("secret"));
    for limit in 0..3 {
        assert!(identity(&dir, &mut FailAfter::lines(limit)).is_err());
    }
    for bad in ["xx", "abcd", &"é".repeat(32)] {
        assert!(parse_public(bad).is_err());
    }
    assert!(revocations(&dir).expect("no revocations").is_empty());
    let key = "AB".repeat(32);
    revoke(&dir, &key, &mut Vec::new()).expect("revoke");
    assert_eq!(mode(&dir.join("revoked.keys")), 0o600);
    assert_eq!(revocations(&dir).expect("policy"), vec![[0xab; 32]]);
    assert!(revoke(&dir, "invalid", &mut Vec::new()).is_err());
    assert!(revoke(&dir, &key, &mut FailAfter::lines(0)).is_err());
    fs::write(dir.join("revoked.keys"), format!("\n{}\ninvalid\n", key)).expect("malformed policy");
    assert!(revocations(&dir).is_err());
    fs::write(dir.join("revoked.keys"), format!("\n{key}\n")).expect("policy");
    assert_eq!(revocations(&dir).expect("policy"), vec![[0xab; 32]]);
    let bad_dir = fresh("policy-dir");
    init(&bad_dir, None, &mut Vec::new()).expect("init");
    fs::create_dir(bad_dir.join("revoked.keys")).expect("unreadable as file");
    assert!(revocations(&bad_dir).is_err());
    assert!(revoke(&bad_dir, &key, &mut Vec::new()).is_err());
}

#[test]
fn a_post_quantum_key_that_cannot_be_generated_leaves_no_identity_behind() {
    let dir = fresh("state-no-pq-key");
    let mut out = Vec::new();
    let error = init_with(&dir, None, &mut out, || {
        Err(ExchangeError::SecretKeyLength { found: 0 })
    })
    .expect_err("key generation failed");
    assert!(error.to_string().contains("secret key"), "{error}");
    assert!(out.is_empty());
    assert_eq!(fs::read_dir(&dir).expect("state directory").count(), 0);
}

fn fresh(label: &str) -> PathBuf {
    paths::temp_dir(label).expect("temp dir").join("node")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn secret_of(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("group secret: "))
        .expect("the secret is printed")
        .to_owned()
}

#[test]
fn init_writes_private_state_and_prints_the_secret_for_the_other_nodes() {
    let dir = fresh("state-new");
    let mut out = Vec::new();
    init(&dir, None, &mut out).expect("init");
    let text = String::from_utf8(out).expect("UTF-8");
    let secret = secret_of(&text);
    assert!(text.contains("on every other node run: snout init --join -"));
    assert_eq!(
        text.matches(&secret).count(),
        1,
        "do not repeat secrets in argv-style instructions"
    );
    assert_eq!(
        fs::read(dir.join("identity.key")).expect("identity").len(),
        32
    );
    assert_eq!(
        fs::read_to_string(dir.join("group.secret")).expect("secret file"),
        format!("{secret}\n")
    );
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("identity.key")), 0o600);
    assert_eq!(mode(&dir.join("group.secret")), 0o600);
    let (_, group) = load(&dir).expect("load");
    let fingerprint_line = text
        .lines()
        .find(|line| line.starts_with("new group "))
        .expect("the fingerprint is printed");
    assert_eq!(
        fingerprint_line,
        format!("new group {}", fingerprint(&group))
    );
}

#[test]
fn join_takes_the_secret_of_the_group_and_prints_its_fingerprint() {
    let first = fresh("state-join-a");
    let mut out = Vec::new();
    init(&first, None, &mut out).expect("init");
    let secret = secret_of(&String::from_utf8(out).expect("UTF-8"));

    let second = fresh("state-join-b");
    let mut out = Vec::new();
    init(&second, Some(&secret.to_lowercase()), &mut out).expect("join");
    let text = String::from_utf8(out).expect("UTF-8");
    assert!(!text.contains("group secret:"));
    let (_, original) = load(&first).expect("load");
    let (_, joined) = load(&second).expect("load");
    assert_eq!(fingerprint(&original), fingerprint(&joined));
    assert!(text.contains(&format!("joined group {}", fingerprint(&joined))));
}

#[test]
fn init_refuses_to_overwrite_an_identity_or_a_secret() {
    let dir = fresh("state-existing");
    init(&dir, None, &mut Vec::new()).expect("init");
    let identity = fs::read(dir.join("identity.key")).expect("identity");
    let secret = fs::read(dir.join("group.secret")).expect("secret");

    let error = init(&dir, None, &mut Vec::new()).expect_err("second init");
    assert!(error.to_string().contains("already has a node identity"));
    assert_eq!(
        fs::read(dir.join("identity.key")).expect("identity"),
        identity
    );
    assert_eq!(fs::read(dir.join("group.secret")).expect("secret"), secret);

    fs::remove_file(dir.join("identity.key")).expect("remove identity");
    assert!(init(&dir, Some("A"), &mut Vec::new()).is_err());
}

#[test]
fn a_join_with_a_bad_secret_writes_nothing() {
    let dir = fresh("state-bad-secret");
    let error = init(&dir, Some("not a secret"), &mut Vec::new()).expect_err("bad secret");
    assert!(matches!(error, AppError::Vpn(message) if message.contains("base32")));
    assert!(!dir.exists());
}

#[test]
fn init_reports_a_directory_it_cannot_create() {
    let blocker = paths::temp_dir("state-blocked")
        .expect("temp dir")
        .join("blocker");
    fs::write(&blocker, b"a file").expect("write");
    let dir = blocker.join("node");
    let error = init(&dir, None, &mut Vec::new()).expect_err("blocked directory");
    assert!(error.to_string().contains("cannot create"));
}

#[test]
fn init_uses_an_existing_empty_directory() {
    let dir = fresh("state-empty");
    fs::create_dir_all(&dir).expect("create");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
    init(&dir, None, &mut Vec::new()).expect("init");
    assert!(dir.join("group.secret").exists());
}

#[test]
fn a_dangling_link_where_a_file_goes_is_reported() {
    let dir = fresh("state-dangling-identity");
    fs::create_dir_all(&dir).expect("create");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
    symlink(dir.join("nowhere"), dir.join("identity.key")).expect("symlink");
    let error = init(&dir, None, &mut Vec::new()).expect_err("dangling identity");
    assert!(error.to_string().contains("cannot write"));

    let dir = fresh("state-dangling-secret");
    fs::create_dir_all(&dir).expect("create");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
    symlink(dir.join("nowhere"), dir.join("group.secret")).expect("symlink");
    let error = init(&dir, None, &mut Vec::new()).expect_err("dangling secret");
    assert!(error.to_string().contains("group.secret"));

    for file in ["rosenpass.secret", "rosenpass.public"] {
        let dir = fresh("state-dangling-rosenpass");
        fs::create_dir_all(&dir).expect("create");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
        symlink(dir.join("nowhere"), dir.join(file)).expect("symlink");
        let error = init(&dir, None, &mut Vec::new()).expect_err("dangling rosenpass key");
        assert!(error.to_string().contains(file), "{file}: {error}");
    }
}

#[test]
fn a_state_file_over_its_size_limit_is_refused() {
    let dir = fresh("state-oversized");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::write(dir.join("identity.key"), [0x11u8; 33]).expect("write");
    let error = load(&dir).err().expect("oversized identity");
    assert!(
        error.to_string().contains("exceeds its 32-byte limit"),
        "{error}"
    );
}

#[test]
fn state_files_that_are_not_text_are_refused() {
    use snoutwire::vpn::state::revocations;
    let dir = fresh("state-not-text");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::write(dir.join("revoked.keys"), [0xff, 0xfe, b'\n']).expect("policy");
    fs::set_permissions(dir.join("revoked.keys"), fs::Permissions::from_mode(0o600))
        .expect("private policy");
    let error = revocations(&dir).expect_err("a policy that is not text");
    assert!(error.to_string().contains("invalid utf-8"), "{error}");
    fs::write(dir.join("group.secret"), [0xff, 0xfe, b'\n']).expect("secret");
    let error = load(&dir).err().expect("a secret that is not text");
    assert!(error.to_string().contains("invalid utf-8"), "{error}");
}

#[test]
fn the_policy_and_the_rosenpass_identity_need_a_private_directory() {
    use snoutwire::vpn::state::revocations;
    let dir = fresh("state-public-dir");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("public");
    let error = revocations(&dir).expect_err("a public directory");
    assert!(
        error.to_string().contains("must be a private directory"),
        "{error}"
    );
    let error = load_rosenpass(&dir).expect_err("a public directory");
    assert!(
        error.to_string().contains("must be a private directory"),
        "{error}"
    );
    // Without search permission the policy cannot be looked up, which is not
    // the same as it being absent.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o600)).expect("unsearchable");
    let error = revocations(&dir).expect_err("an unsearchable directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
    assert!(error.to_string().contains("Permission denied"), "{error}");
}

#[test]
fn a_failing_output_stops_init_at_each_line_it_writes() {
    for lines in 0..4 {
        let mut out = FailAfter::lines(lines);
        let error = init(&fresh("state-out-new"), None, &mut out).expect_err("output");
        assert!(matches!(error, AppError::Io(_)), "line {lines}: {error}");
    }
    let secret = Secret::generate().to_string();
    for lines in 0..2 {
        let mut out = FailAfter::lines(lines);
        let error = init(&fresh("state-out-join"), Some(&secret), &mut out).expect_err("output");
        assert!(matches!(error, AppError::Io(_)), "line {lines}: {error}");
    }
}

#[test]
fn load_reports_each_missing_or_damaged_part() {
    let dir = fresh("state-load");
    assert!(
        load(&dir)
            .err()
            .expect("no state")
            .to_string()
            .contains("run `snout init` first")
    );

    init(&dir, None, &mut Vec::new()).expect("init");
    fs::write(dir.join("identity.key"), [0u8; 31]).expect("write");
    let error = load(&dir).err().expect("short identity");
    assert!(error.to_string().contains("is not a 32-byte identity"));

    fs::write(dir.join("identity.key"), [0x11u8; 32]).expect("write");
    fs::write(dir.join("group.secret"), "not a secret\n").expect("write");
    let error = load(&dir).err().expect("bad secret");
    assert!(error.to_string().contains("group secret is not 52 base32"));

    fs::remove_file(dir.join("group.secret")).expect("remove");
    let error = load(&dir).err().expect("missing secret");
    assert!(error.to_string().contains("run `snout init` first"));
}

#[test]
fn the_fingerprint_is_the_first_four_bytes_of_the_topic_in_hex() {
    let group = Group::new(Secret::generate());
    let fingerprint = fingerprint(&group);
    let [a, b, c, d, ..] = group.topic();
    assert_eq!(fingerprint, format!("{a:02x}{b:02x}{c:02x}{d:02x}"));
    assert_eq!(fingerprint.len(), 8);
}

#[test]
fn init_writes_a_rosenpass_identity_that_loads_back_privately() {
    let dir = fresh("state-rosenpass");
    init(&dir, None, &mut Vec::new()).expect("init");
    let stored = load_rosenpass(&dir).expect("the rosenpass identity loads");
    assert_eq!(stored.public().len(), PUBLIC_KEY_LEN);
    assert_eq!(
        fs::read(dir.join("rosenpass.public")).expect("public key file"),
        stored.public()
    );
    assert_eq!(
        fs::read(dir.join("rosenpass.secret")).expect("secret key file"),
        stored.secret()
    );
    assert_eq!(mode(&dir.join("rosenpass.public")), 0o600);
    assert_eq!(mode(&dir.join("rosenpass.secret")), 0o600);
}

#[test]
fn each_node_gets_its_own_rosenpass_identity() {
    let first = fresh("state-rosenpass-first");
    let second = fresh("state-rosenpass-second");
    init(&first, None, &mut Vec::new()).expect("first init");
    init(&second, None, &mut Vec::new()).expect("second init");
    assert_ne!(
        load_rosenpass(&first).expect("first").public(),
        load_rosenpass(&second).expect("second").public(),
        "two nodes must not share a post-quantum identity"
    );
}

#[test]
fn a_damaged_rosenpass_secret_is_refused() {
    let dir = fresh("state-rosenpass-damaged");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::write(dir.join("rosenpass.secret"), [0u8; 10]).expect("write");
    let error = load_rosenpass(&dir).expect_err("short secret");
    assert!(
        error.to_string().contains("10 bytes"),
        "the length of the damaged key is reported: {error}"
    );
}

#[test]
fn a_same_length_mismatched_rosenpass_identity_is_refused_at_startup() {
    let dir = fresh("mismatched-pq");
    init(&dir, None, &mut Vec::new()).expect("init");
    let other = snoutwire_rosenpass::Keypair::generate().expect("other identity");
    fs::write(dir.join("rosenpass.public"), other.public()).expect("replace public key");
    assert!(load_rosenpass(&dir).is_err());
}

#[test]
fn a_node_without_a_rosenpass_public_key_is_told_to_init() {
    let dir = fresh("state-rosenpass-missing");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::remove_file(dir.join("rosenpass.public")).expect("remove");
    let error = load_rosenpass(&dir).expect_err("missing public key");
    assert!(error.to_string().contains("run `snout init` first"));
}

#[test]
fn state_refuses_public_directories_files_and_symlinked_secrets() {
    let dir = fresh("public-state");
    fs::create_dir_all(&dir).expect("directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("public");
    assert!(init(&dir, None, &mut Vec::new()).is_err());
    assert!(!dir.join("group.secret").exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("private");
    init(&dir, None, &mut Vec::new()).expect("init");
    fs::set_permissions(dir.join("group.secret"), fs::Permissions::from_mode(0o644))
        .expect("public secret");
    assert!(load(&dir).is_err());
    fs::set_permissions(dir.join("group.secret"), fs::Permissions::from_mode(0o600))
        .expect("private secret");
    let link = fresh("linked-state");
    symlink(&dir, &link).expect("symlink directory");
    assert!(load(&link).is_err());
    let linked_key = dir.join("revoked.keys");
    symlink(dir.join("group.secret"), &linked_key).expect("linked policy");
    assert!(snoutwire::vpn::state::revocations(&dir).is_err());
    assert!(snoutwire::vpn::state::revoke(&dir, &"ab".repeat(32), &mut Vec::new()).is_err());
    load(&dir).expect("secret was not modified through policy symlink");
}

#[test]
fn init_does_not_overwrite_a_partial_state() {
    let dir = fresh("state-rosenpass-partial");
    init(&dir, None, &mut Vec::new()).expect("init");
    let identity = fs::read(dir.join("identity.key")).expect("identity");
    fs::remove_file(dir.join("rosenpass.secret")).expect("remove");
    assert!(init(&dir, None, &mut Vec::new()).is_err());
    assert_eq!(
        fs::read(dir.join("identity.key")).expect("identity"),
        identity
    );
    assert!(!dir.join("rosenpass.secret").exists());
}
