// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::path::{Path, PathBuf};

use crate::error::XtaskError;
use crate::exec::{Invocation, Runner, is_on_path};
use crate::{banned, doc};

pub const NETWORK_CRATE: &str = "snoutwire-nic-drivers";
pub const DEV_IMAGE: &str = "snoutwire-dev";
pub const CREUSOT_VERSION: &str = "0.14.0";
pub const CREUSOT_REPOSITORY: &str = "https://github.com/creusot-rs/creusot";
pub const CREUSOT_PROOFS: &str = "proofs/creusot";
// Both under `target/`, so that `cargo clean` removes the installer's
// checkout and the build of the proofs workspace.
pub const CREUSOT_CHECKOUT: &str = "target/creusot-install";
pub const CREUSOT_TARGET: &str = "target/creusot";
// Provers running at once.
pub const CREUSOT_JOBS: &str = "4";
// Full versions: `cargo install --version` rejects a partial one.
pub const TYPST_VERSION: &str = "0.15.1";
pub const CARGO_AUDIT_VERSION: &str = "0.22.2";
pub const CARGO_DENY_VERSION: &str = "0.20.2";
pub const DENY_CONFIG: &str = "deny.toml";
// The gate measures production code; xtask and proofs are tooling.
const COVERAGE_FLAGS: [&str; 9] = [
    "llvm-cov",
    "--workspace",
    "--exclude",
    "xtask",
    "--ignore-filename-regex",
    r"xtask/|proofs/",
    "--fail-under-lines=100",
    "--fail-under-regions=100",
    "--fail-under-functions=100",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Environment {
    pub container_engine: Option<String>,
    pub image: Option<String>,
    pub root: PathBuf,
    pub uid: String,
    pub gid: String,
    pub interactive: bool,
}

pub fn fmt_check(runner: &mut dyn Runner) -> Result<(), XtaskError> {
    runner.run(&Invocation::new("cargo", ["fmt", "--all", "--", "--check"]))
}

pub fn clippy(runner: &mut dyn Runner) -> Result<(), XtaskError> {
    runner.run(&Invocation::new(
        "cargo",
        [
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    ))
}

pub fn test(runner: &mut dyn Runner) -> Result<(), XtaskError> {
    runner.run(&Invocation::new("cargo", ["test", "--workspace"]))
}

pub fn coverage(runner: &mut dyn Runner, extra: &[String]) -> Result<(), XtaskError> {
    let args = COVERAGE_FLAGS
        .iter()
        .map(|flag| (*flag).to_owned())
        .chain(extra.iter().cloned());
    runner.run(&Invocation::new("cargo", args))
}

fn cargo_subcommand_installed(
    runner: &mut dyn Runner,
    subcommand: &str,
) -> Result<bool, XtaskError> {
    runner.succeeds(&Invocation::new("cargo", [subcommand, "--version"]))
}

fn needs_install(
    installed: bool,
    package: &str,
    install_if_missing: bool,
) -> Result<bool, XtaskError> {
    if installed {
        return Ok(false);
    }
    if install_if_missing {
        Ok(true)
    } else {
        Err(XtaskError::ToolMissing {
            package: package.to_owned(),
        })
    }
}

// Reports whether an installation happened, for tools with a one-time setup.
pub(crate) fn install_if_absent(
    runner: &mut dyn Runner,
    installed: bool,
    package: &str,
    version: &str,
    install_if_missing: bool,
) -> Result<bool, XtaskError> {
    if !needs_install(installed, package, install_if_missing)? {
        return Ok(false);
    }
    runner.run(&Invocation::new(
        "cargo",
        ["install", "--locked", package, "--version", version],
    ))?;
    Ok(true)
}

// Creusot proves a contract for every input there is.
pub fn proof(
    runner: &mut dyn Runner,
    env: &Environment,
    install_if_missing: bool,
    extra: &[String],
) -> Result<(), XtaskError> {
    // `cargo creusot` has no `--version` flag; `version` is a subcommand.
    let installed = runner.succeeds(&Invocation::new("cargo", ["creusot", "version"]))?;
    if needs_install(installed, "creusot", install_if_missing)? {
        install_creusot(runner, &env.root)?;
    }
    let args = ["creusot", "-j", CREUSOT_JOBS]
        .iter()
        .map(|flag| (*flag).to_owned())
        .chain(extra.iter().cloned());
    runner.run(
        &Invocation::new("cargo", args)
            .in_directory(&env.root.join(CREUSOT_PROOFS))
            .with_variable(
                "CARGO_TARGET_DIR",
                &env.root.join(CREUSOT_TARGET).display().to_string(),
            ),
    )
}

// Creusot is not on crates.io: its installer builds it from a tagged
// checkout, and the Why3 platform it proves with comes from an opam switch
// the installer creates under the user's data directory.
fn install_creusot(runner: &mut dyn Runner, root: &Path) -> Result<(), XtaskError> {
    if !is_on_path(runner, "opam")? {
        return Err(XtaskError::OpamMissing);
    }
    if !runner.succeeds(&Invocation::new("opam", ["var", "root"]))? {
        runner.run(&Invocation::new(
            "opam",
            ["init", "--bare", "--yes", "--no-setup"],
        ))?;
    }
    // The Why3 IDE needs GTK and the gate has no use for it: this variable
    // is how Creusot's dependency list leaves the IDE out.
    runner.run(&Invocation::new(
        "opam",
        ["--cli=2.1", "var", "--global", "in-creusot-ci=true"],
    ))?;
    let checkout = root.join(CREUSOT_CHECKOUT);
    if checkout.is_dir() {
        runner.remove_dir(&checkout)?;
    }
    runner.run(&Invocation::new(
        "git",
        [
            "clone",
            "--depth=1",
            "--branch",
            &format!("v{CREUSOT_VERSION}"),
            CREUSOT_REPOSITORY,
            &checkout.display().to_string(),
        ],
    ))?;
    // Under `cargo xtask`, rustup has pinned the outer cargo's toolchain in
    // the environment; dropped, so that the checkout's own `rust-toolchain`
    // file selects the nightly, with `rustc-dev`, the installer compiles with.
    runner.run(
        &Invocation::new("./INSTALL", std::iter::empty::<&str>())
            .in_directory(&checkout)
            .without_variable("RUSTUP_TOOLCHAIN"),
    )
}

pub fn network_test(runner: &mut dyn Runner, extra: &[String]) -> Result<(), XtaskError> {
    let args = ["test", "--package", NETWORK_CRATE, "--"]
        .into_iter()
        .map(str::to_owned)
        .chain(extra.iter().cloned());
    runner.run(&Invocation::new("cargo", args))
}

pub fn doc(
    runner: &mut dyn Runner,
    env: &Environment,
    install_if_missing: bool,
) -> Result<(), XtaskError> {
    let installed = is_on_path(runner, "typst")?;
    install_if_absent(
        runner,
        installed,
        "typst-cli",
        TYPST_VERSION,
        install_if_missing,
    )?;
    let source = env.root.join(doc::TYPST_SOURCE);
    let pdf = env.root.join(doc::PDF_OUTPUT);
    doc::write(
        &env.root,
        Path::new(doc::TYPST_SOURCE),
        &doc::assemble(&env.root)?,
    )?;
    runner.note(&format!("wrote {}", source.display()))?;
    runner.run(&Invocation::new(
        "typst",
        [
            "compile",
            "--root",
            &env.root.display().to_string(),
            &source.display().to_string(),
            &pdf.display().to_string(),
        ],
    ))?;
    runner.note(&format!("output: {}", pdf.display()))
}

// Both tools need the network for the advisory database, and their verdict
// changes over time without any change to the tree: `ci` runs them first,
// so that a tree is never built on a dependency it should not carry.
pub fn security_audit(
    runner: &mut dyn Runner,
    env: &Environment,
    install_if_missing: bool,
) -> Result<(), XtaskError> {
    for (subcommand, package, version) in [
        ("audit", "cargo-audit", CARGO_AUDIT_VERSION),
        ("deny", "cargo-deny", CARGO_DENY_VERSION),
    ] {
        let installed = cargo_subcommand_installed(runner, subcommand)?;
        install_if_absent(runner, installed, package, version, install_if_missing)?;
    }
    // Both tools resolve the tree from the working directory by default,
    // which may be a member crate: the paths pin them to the workspace.
    let lockfile = env.root.join("Cargo.lock").display().to_string();
    runner.run(&Invocation::new(
        "cargo",
        ["audit", "--deny", "warnings", "--file", &lockfile],
    ))?;
    let manifest = env.root.join("Cargo.toml").display().to_string();
    let policy = env.root.join(DENY_CONFIG).display().to_string();
    runner.run(&Invocation::new(
        "cargo",
        [
            "deny",
            "--manifest-path",
            &manifest,
            "--config",
            &policy,
            "check",
        ],
    ))
}

// The proofs come last: they are the slowest gate and prove code the
// quicker gates have already accepted. A hosted runner does not have the
// time for them, hence the switch that leaves them out.
pub fn ci(
    runner: &mut dyn Runner,
    env: &Environment,
    install_if_missing: bool,
    with_proofs: bool,
) -> Result<(), XtaskError> {
    security_audit(runner, env, install_if_missing)?;
    banned::check(&env.root)?;
    runner.note("banned-word scan: clean")?;
    fmt_check(runner)?;
    clippy(runner)?;
    test(runner)?;
    coverage(runner, &[])?;
    if !with_proofs {
        return runner.note("proofs: skipped (run `cargo xtask proof`)");
    }
    proof(runner, env, install_if_missing, &[])
}

pub fn dev(
    runner: &mut dyn Runner,
    env: &Environment,
    command: &[String],
) -> Result<(), XtaskError> {
    let engine = container_engine(runner, env)?;
    let image = env.image.clone().unwrap_or_else(|| DEV_IMAGE.to_owned());
    let root = env.root.display().to_string();
    runner.run(&Invocation::new(
        engine.as_str(),
        [
            "build",
            "--target",
            "dev",
            "--build-arg",
            &format!("UID={}", env.uid),
            "--build-arg",
            &format!("GID={}", env.gid),
            "-t",
            &image,
            &root,
        ],
    ))?;

    let mut args = vec!["run", "--rm", "--init", "-w", "/work"];
    if env.interactive {
        args.push("-it");
    }
    if engine == "podman" {
        // Rootless podman: keep the host UID inside the container so the bind
        // mount stays writable.
        args.push("--userns=keep-id");
    }
    let sources = format!("{root}:/work:z");
    args.extend([
        "-v",
        sources.as_str(),
        "-v",
        "snoutwire-cargo-registry:/usr/local/cargo/registry:z",
        "-v",
        "snoutwire-target:/work/target:z",
        image.as_str(),
    ]);
    if command.is_empty() {
        args.push("sh");
    } else {
        args.extend(command.iter().map(String::as_str));
    }
    runner.run(&Invocation::new(engine.as_str(), args))
}

fn container_engine(runner: &mut dyn Runner, env: &Environment) -> Result<String, XtaskError> {
    if let Some(engine) = &env.container_engine {
        return Ok(engine.clone());
    }
    for candidate in ["podman", "docker"] {
        if is_on_path(runner, candidate)? {
            return Ok(candidate.to_owned());
        }
    }
    Err(XtaskError::NoContainerEngine)
}
