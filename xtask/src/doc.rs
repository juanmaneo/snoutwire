// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::XtaskError;
use crate::markdown::{escape, markdown_to_typst};

pub const TYPST_SOURCE: &str = "target/doc/snoutwire.typ";
pub const PDF_OUTPUT: &str = "target/doc/snoutwire.pdf";

// Reading order of the specification; chapters absent from the checkout are
// skipped and any other `doc/*.md` follows alphabetically.
const DOC_ORDER: [&str; 12] = [
    "overview.md",
    "architecture.md",
    "fragmentation-protocol.md",
    "features.md",
    "configuration.md",
    "monitoring.md",
    "heartbeat.md",
    "nic-hal.md",
    "security.md",
    "post-quantum-and-tunnel.md",
    "testing.md",
    "development.md",
];

const PREAMBLE: &str = r#"#set page(paper: "a4", margin: 2cm, numbering: "1 / 1")
#set heading(numbering: "1.1")
#set table(stroke: 0.5pt + luma(160), inset: 5pt)
#show raw: set text(font: "DejaVu Sans Mono")
#show raw.where(block: true): block.with(width: 100%, fill: luma(245), inset: 6pt, radius: 3pt)
#show link: underline

#page(numbering: none)[
  #align(center + horizon)[
    #image("/doc/assets/snoutwire.png", width: 50%, alt: "Snoutwire")
    #v(1cm)
    #text(size: 28pt, weight: "bold")[Snoutwire]
    #v(0.5em)
    #text(size: 14pt)[A fragmenting tunnel for small-MTU transports]
    #v(1cm)
    Version {version} \
    #datetime.today().display()
  ]
]

#outline(depth: 2)
"#;

pub fn assemble(root: &Path) -> Result<String, XtaskError> {
    let version = workspace_version(root)?;
    let mut typst = PREAMBLE.replace("{version}", &escape(&version));
    for relative in sources(root)? {
        let markdown = read(root, &relative)?;
        let body = markdown_to_typst(&markdown).map_err(|error| XtaskError::MarkdownFile {
            path: relative.display().to_string(),
            reason: error.to_string(),
        })?;
        typst.push_str("\n#pagebreak(weak: true)\n// ");
        typst.push_str(&relative.display().to_string());
        typst.push('\n');
        typst.push_str(&body);
    }
    Ok(typst)
}

pub fn sources(root: &Path) -> Result<Vec<PathBuf>, XtaskError> {
    let root_readme = PathBuf::from("README.md");
    let mut readmes = Vec::new();
    for parent in ["crates", "bins"] {
        for name in subdirectories(root, Path::new(parent))? {
            readmes.push(Path::new(parent).join(name).join("README.md"));
        }
    }
    readmes.push(PathBuf::from("xtask/README.md"));
    for prover in subdirectories(root, Path::new("proofs"))? {
        readmes.push(Path::new("proofs").join(prover).join("README.md"));
    }
    let missing: Vec<String> = std::iter::once(&root_readme)
        .chain(readmes.iter())
        .filter(|relative| !root.join(relative).is_file())
        .map(|relative| relative.display().to_string())
        .collect();
    if !missing.is_empty() {
        return Err(XtaskError::ReadmeMissing { paths: missing });
    }
    let mut files = vec![root_readme];
    files.extend(doc_chapters(root)?);
    files.extend(readmes);
    Ok(files)
}

fn doc_chapters(root: &Path) -> Result<Vec<PathBuf>, XtaskError> {
    let dir = Path::new("doc");
    let mut names: Vec<String> = entries(root, dir)?
        .into_iter()
        .filter(|(name, is_dir)| !is_dir && name.ends_with(".md"))
        .map(|(name, _)| name)
        .collect();
    if names.is_empty() {
        return Err(XtaskError::NoMarkdown {
            dir: dir.display().to_string(),
        });
    }
    names.sort();
    let mut ordered: Vec<String> = DOC_ORDER
        .iter()
        .filter(|fixed| names.iter().any(|name| name == *fixed))
        .map(|fixed| (*fixed).to_owned())
        .collect();
    ordered.extend(
        names
            .into_iter()
            .filter(|name| !DOC_ORDER.contains(&name.as_str())),
    );
    Ok(ordered.into_iter().map(|name| dir.join(name)).collect())
}

fn subdirectories(root: &Path, dir: &Path) -> Result<Vec<String>, XtaskError> {
    let mut names: Vec<String> = entries(root, dir)?
        .into_iter()
        .filter(|(_, is_dir)| *is_dir)
        .map(|(name, _)| name)
        .collect();
    names.sort();
    Ok(names)
}

fn entries(root: &Path, dir: &Path) -> Result<Vec<(String, bool)>, XtaskError> {
    let failure = |error: std::io::Error| XtaskError::ReadFile {
        path: dir.display().to_string(),
        reason: error.to_string(),
    };
    let mut names = Vec::new();
    for entry in fs::read_dir(root.join(dir)).map_err(failure)? {
        let entry = entry.map_err(failure)?;
        let is_dir = entry.file_type().map_err(failure)?.is_dir();
        names.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
    }
    Ok(names)
}

fn read(root: &Path, relative: &Path) -> Result<String, XtaskError> {
    fs::read_to_string(root.join(relative)).map_err(|error| XtaskError::ReadFile {
        path: relative.display().to_string(),
        reason: error.to_string(),
    })
}

pub fn write(root: &Path, relative: &Path, content: &str) -> Result<(), XtaskError> {
    let failure = |error: std::io::Error| XtaskError::WriteFile {
        path: relative.display().to_string(),
        reason: error.to_string(),
    };
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(failure)?;
    }
    fs::write(&path, content).map_err(failure)
}

pub fn workspace_version(root: &Path) -> Result<String, XtaskError> {
    let manifest = Path::new("Cargo.toml");
    let mut in_workspace_package = false;
    for line in read(root, manifest)?.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_workspace_package = line == "[workspace.package]";
            continue;
        }
        if !in_workspace_package {
            continue;
        }
        let Some(rest) = line.strip_prefix("version") else {
            continue;
        };
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let Some((_, quoted)) = value.split_once('"') else {
            continue;
        };
        let Some((version, _)) = quoted.split_once('"') else {
            continue;
        };
        return Ok(version.to_owned());
    }
    Err(XtaskError::VersionMissing {
        path: manifest.display().to_string(),
    })
}
