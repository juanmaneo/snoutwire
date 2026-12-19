# xtask

Project automation, run as `cargo xtask <command>` from any directory (the alias `xtask = "run --quiet --package xtask --"` is in `.cargo/config.toml`). xtask is tooling, outside the [coverage gate](../doc/testing.md#coverage-gate); its tests check the command surface and the OS network test invocation. It follows the workspace lints and reports failures as the typed `XtaskError`.

| Command | Effect |
| --- | --- |
| `ci` | Runs the [gates](#gates-in-ci) in order. `--skip-proofs` stops after the coverage gate, for hosted runners without time for the Creusot install |
| `coverage` | `cargo llvm-cov` with the flags of the [coverage gate](../doc/testing.md#coverage-gate). Extra arguments go to `cargo llvm-cov` |
| `proof` | `cargo creusot -j 4` in `proofs/creusot`, built under `target/creusot` ([proof scope](../proofs/creusot/README.md)). Extra arguments go to `cargo creusot`. If `cargo creusot version` fails, installs Creusot 0.14.0 (see below) |
| `security-audit` | `cargo audit --deny warnings` on the root `Cargo.lock`, then `cargo deny check` with `deny.toml` ([what they check](../doc/testing.md#dependency-audit)). Installs `cargo-audit` 0.22.2 and `cargo-deny` 0.20.2 when missing |
| `doc` | Builds the PDF documentation ([Documentation build](#documentation-build)). Installs `typst-cli` 0.15.1 when `typst` is not on `PATH` |
| `network-test` | `cargo test --package snoutwire-nic-drivers`, with extra arguments passed after `--` |
| `clean` | Removes stray `*.profraw` coverage profiles (not searching `target` or `.git`). `--all` also runs `cargo clean` and removes Creusot's `verif` and `.why3find` under `proofs/creusot`. All Cargo build output is in the workspace `target/` |
| `dev` | Builds the `dev` target of the root `Dockerfile` (every run) as `snoutwire-dev` or `SNOUTWIRE_IMAGE`, passing the checkout owner's UID and GID as build arguments so bind-mounted files keep their ownership. Then runs the given command, or `sh`, in that image with the checkout at `/work`, and the cargo registry and `target` in the named volumes `snoutwire-cargo-registry` and `snoutwire-target` |

Tools are installed on first use, the cargo ones with `cargo install --locked` at the versions above. With `--no-install` (on `ci`, `proof`, `security-audit` and `doc`), a missing tool is an error instead.

**Creusot install.** xtask clones the `v0.14.0` tag into `target/creusot-install` and runs its `INSTALL` script, which builds the Why3 platform in an opam switch. This needs `opam` and `git` from the system package manager. If no opam root exists, xtask runs `opam init --bare` first, and it sets `in-creusot-ci=true` to leave out the Why3 IDE.

## Options and environment

`--dry-run` is global, so it can go before or after the command. It prints each command and file removal instead of running it. Tool probes are assumed to succeed, so the printout shows the path where every tool is present and no install. Files that a task writes directly, such as the Typst source of `doc`, are still written.

The workspace root is the parent of `xtask`'s manifest directory.

| Variable | Use |
| --- | --- |
| `CONTAINER_ENGINE` | Container engine for `dev`. When unset, the first of `podman` and `docker` on `PATH`; with neither, the command fails. With podman, `dev` adds `--userns=keep-id` |
| `SNOUTWIRE_IMAGE` | Image name for `dev` (default `snoutwire-dev`) |

## Gates in `ci`

`ci` runs the [quality gates](../doc/testing.md#quality-gates) in that order, from `security-audit` to `proof`, and stops at the first failure. With `--skip-proofs` it prints ``proofs: skipped (run `cargo xtask proof`)`` instead of running `proof`.

## Documentation build

`doc` assembles one Typst document from, in order:

1. The root `README.md`.
2. The `doc/*.md` chapters: `overview.md`, `architecture.md`, `fragmentation-protocol.md`, `features.md`, `configuration.md`, `monitoring.md`, `heartbeat.md`, `nic-hal.md`, `security.md`, `post-quantum-and-tunnel.md`, `testing.md`, `development.md`. Missing chapters are skipped; any other `doc/*.md` follows in name order.
3. `crates/*/README.md`, `bins/*/README.md`, `xtask/README.md` and `proofs/*/README.md`, in name order.

Each file starts a new page, preceded by a Typst comment naming its path. The title page shows the logo (`doc/assets/snoutwire.png`), the workspace version and the build date, followed by a table of contents of depth 2. The source is written to `target/doc/snoutwire.typ` and compiled with `typst compile --root <checkout>` into `target/doc/snoutwire.pdf`, so image paths are relative to the checkout. A crate, binary, prover or `xtask` directory without a README is an error listing the missing files, as is a `doc/` directory with no Markdown file.

### Markdown converter

`markdown.rs` converts Markdown to Typst with pulldown-cmark 0.13, with tables, strikethrough and footnotes enabled. It supports headings, paragraphs, emphasis, strong, strikethrough, inline code, fenced code blocks (with their language), indented code blocks, nested bullet and numbered lists, tables with a bold header row, absolute links (URLs containing `://`, and `mailto:`), images (paths written from the workspace root), block quotes, horizontal rules, hard and soft breaks, and footnotes. Relative links keep only their text, HTML is dropped, and Mermaid fences appear as their source. Math, task lists, definition lists, superscripts, subscripts and metadata blocks are not enabled in the parser, so their syntax stays plain text; if their events ever appear, the converter returns `XtaskError::Markdown`.

## Structure

- `lib.rs`: library root; declares the modules below and re-exports their main types.
- `main.rs`: the binary. Reads the environment variables above, finds the workspace root from `CARGO_MANIFEST_DIR`, and runs the command with the process runner, or the dry runner under `--dry-run`.
- `cli`: the clap surface, and `execute`, which dispatches each command.
- `tasks`: one function per command, and the pinned tool versions.
- `exec`: the `Runner` trait with `ProcessRunner` and `DryRunner`. `Invocation` holds the program, arguments, working directory, and environment variables to set and remove.
- `host`: the checkout owner's UID and GID for the `dev` image (1000 and 1000 on non-Unix hosts).
- `markdown`: Markdown to Typst conversion.
- `doc`: document assembly and the Typst preamble.
- `banned`: the banned-word scan.
- `clean`: the profile sweep.
- `error`: `XtaskError`.

Dependencies (workspace versions): `anyhow`, `clap`, `pulldown-cmark` and `thiserror`.
