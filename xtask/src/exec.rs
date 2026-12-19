// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::XtaskError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub program: String,
    pub args: Vec<String>,
    pub directory: Option<PathBuf>,
    pub variables: Vec<(String, String)>,
    pub unset_variables: Vec<String>,
}

impl Invocation {
    pub fn new<P: Into<String>, A: IntoIterator<Item = S>, S: Into<String>>(
        program: P,
        args: A,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            directory: None,
            variables: Vec::new(),
            unset_variables: Vec::new(),
        }
    }

    #[must_use]
    pub fn in_directory(mut self, directory: &Path) -> Self {
        self.directory = Some(directory.to_path_buf());
        self
    }

    #[must_use]
    pub fn with_variable(mut self, name: &str, value: &str) -> Self {
        self.variables.push((name.to_owned(), value.to_owned()));
        self
    }

    #[must_use]
    pub fn without_variable(mut self, name: &str) -> Self {
        self.unset_variables.push(name.to_owned());
        self
    }

    #[must_use]
    pub fn display(&self) -> String {
        let mut line = String::new();
        if let Some(directory) = &self.directory {
            line.push_str("cd ");
            line.push_str(&directory.display().to_string());
            line.push_str(" && ");
        }
        if !self.unset_variables.is_empty() {
            line.push_str("env");
            for name in &self.unset_variables {
                line.push_str(" -u ");
                line.push_str(name);
            }
            line.push(' ');
        }
        for (name, value) in &self.variables {
            line.push_str(name);
            line.push('=');
            line.push_str(value);
            line.push(' ');
        }
        line.push_str(&self.program);
        for arg in &self.args {
            line.push(' ');
            line.push_str(arg);
        }
        line
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        for name in &self.unset_variables {
            command.env_remove(name);
        }
        command.envs(self.variables.iter().map(|(name, value)| (name, value)));
        if let Some(directory) = &self.directory {
            command.current_dir(directory);
        }
        command
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

pub trait Runner {
    fn run(&mut self, invocation: &Invocation) -> Result<(), XtaskError>;
    fn succeeds(&mut self, invocation: &Invocation) -> Result<bool, XtaskError>;
    fn output(&mut self, invocation: &Invocation) -> Result<Output, XtaskError>;
    fn remove_file(&mut self, path: &Path) -> Result<(), XtaskError>;
    fn remove_dir(&mut self, path: &Path) -> Result<(), XtaskError>;
    fn note(&mut self, message: &str) -> Result<(), XtaskError>;
    // For the tasks that go on to read what a command printed, which a dry
    // run has nothing of.
    fn is_dry(&self) -> bool;
}

pub fn is_on_path(runner: &mut dyn Runner, program: &str) -> Result<bool, XtaskError> {
    runner.succeeds(&Invocation::new(
        "sh",
        ["-c", "command -v \"$1\"", "sh", program],
    ))
}

fn removal_failure(path: &Path, error: &std::io::Error) -> XtaskError {
    XtaskError::Remove {
        path: path.display().to_string(),
        reason: error.to_string(),
    }
}

pub struct ProcessRunner<'a> {
    log: &'a mut dyn Write,
}

impl<'a> ProcessRunner<'a> {
    pub fn new(log: &'a mut dyn Write) -> Self {
        Self { log }
    }
}

impl Runner for ProcessRunner<'_> {
    fn run(&mut self, invocation: &Invocation) -> Result<(), XtaskError> {
        writeln!(self.log, "$ {}", invocation.display())?;
        let status = invocation
            .command()
            .status()
            .map_err(|error| XtaskError::CannotStart {
                command: invocation.display(),
                reason: error.to_string(),
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(XtaskError::CommandFailed {
                command: invocation.display(),
                status: status.to_string(),
            })
        }
    }

    fn succeeds(&mut self, invocation: &Invocation) -> Result<bool, XtaskError> {
        let status = invocation
            .command()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|error| XtaskError::CannotStart {
                command: invocation.display(),
                reason: error.to_string(),
            })?;
        Ok(status.success())
    }

    fn output(&mut self, invocation: &Invocation) -> Result<Output, XtaskError> {
        let output = invocation
            .command()
            .stdin(Stdio::null())
            .output()
            .map_err(|error| XtaskError::CannotStart {
                command: invocation.display(),
                reason: error.to_string(),
            })?;
        Ok(Output {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn remove_file(&mut self, path: &Path) -> Result<(), XtaskError> {
        writeln!(self.log, "rm {}", path.display())?;
        fs::remove_file(path).map_err(|error| removal_failure(path, &error))
    }

    fn remove_dir(&mut self, path: &Path) -> Result<(), XtaskError> {
        writeln!(self.log, "rm -r {}", path.display())?;
        fs::remove_dir_all(path).map_err(|error| removal_failure(path, &error))
    }

    fn note(&mut self, message: &str) -> Result<(), XtaskError> {
        writeln!(self.log, "{message}")?;
        Ok(())
    }

    fn is_dry(&self) -> bool {
        false
    }
}

pub struct DryRunner<'a> {
    log: &'a mut dyn Write,
}

impl<'a> DryRunner<'a> {
    pub fn new(log: &'a mut dyn Write) -> Self {
        Self { log }
    }
}

impl Runner for DryRunner<'_> {
    fn run(&mut self, invocation: &Invocation) -> Result<(), XtaskError> {
        writeln!(self.log, "$ {}", invocation.display())?;
        Ok(())
    }

    // Probes report success so that a dry run lists the longest command path.
    fn succeeds(&mut self, _invocation: &Invocation) -> Result<bool, XtaskError> {
        Ok(true)
    }

    fn output(&mut self, _invocation: &Invocation) -> Result<Output, XtaskError> {
        Ok(Output {
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn remove_file(&mut self, path: &Path) -> Result<(), XtaskError> {
        writeln!(self.log, "rm {}", path.display())?;
        Ok(())
    }

    fn remove_dir(&mut self, path: &Path) -> Result<(), XtaskError> {
        writeln!(self.log, "rm -r {}", path.display())?;
        Ok(())
    }

    fn note(&mut self, message: &str) -> Result<(), XtaskError> {
        writeln!(self.log, "{message}")?;
        Ok(())
    }

    fn is_dry(&self) -> bool {
        true
    }
}
