// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! A supervised IPFS worker process in an application-owned repository. The
//! worker talks over its standard input and output; its standard error goes to
//! a bounded log in the repository.
use crate::{Ipfs, private};
use std::ffi::OsString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const STARTUP: Duration = Duration::from_secs(30);
const LOG_LIMIT: u64 = 4 * 1024 * 1024;

pub struct Managed {
    child: Child,
    client: Ipfs,
    peer: String,
    /// A restarted worker that has not said it is ready yet, and its deadline.
    starting: Option<(Receiver<String>, Instant)>,
    program: PathBuf,
    args: Vec<OsString>,
    output: Arc<Mutex<File>>,
    log: PathBuf,
    _lock: File,
}

impl Managed {
    /// Starts `program` with `args` as the worker of `repo`, and waits until it
    /// is ready. The repository is created private, and locked for this process.
    ///
    /// # Errors
    /// Fails when the repository is not private or is in use, or the worker does
    /// not start.
    pub fn start(repo: &Path, program: &Path, args: &[OsString]) -> io::Result<Self> {
        Self::start_within(repo, program, args, STARTUP)
    }

    fn start_within(
        repo: &Path,
        program: &Path,
        args: &[OsString],
        startup: Duration,
    ) -> io::Result<Self> {
        let (lock, log, output) = prepare(repo)?;
        let output = Arc::new(Mutex::new(output));
        let (child, (stdin, stdout)) = spawn(program, args, &output)?;
        let (client, ready) = Ipfs::over(stdout, stdin);
        let mut managed = Self {
            child,
            client,
            peer: String::new(),
            starting: None,
            program: program.to_owned(),
            args: args.to_vec(),
            output,
            log,
            _lock: lock,
        };
        match ready.recv_timeout(startup) {
            Ok(peer) => managed.peer = peer,
            Err(error) => {
                let what = match error {
                    RecvTimeoutError::Timeout => "did not become ready",
                    RecvTimeoutError::Disconnected => "stopped",
                };
                return Err(managed.stop(what));
            }
        }
        Ok(managed)
    }

    #[must_use]
    pub fn client(&self) -> Ipfs {
        self.client.clone()
    }

    /// The worker's IPFS peer id.
    #[must_use]
    pub fn peer(&self) -> &str {
        &self.peer
    }

    fn stop(&mut self, what: &str) -> io::Error {
        let _ = self.child.kill();
        let _ = self.child.wait();
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the IPFS worker {what}; see {}", self.log.display()),
        )
    }

    /// Restarts an exited worker. Every clone of the client moves to the new
    /// worker; readiness is checked by [`Managed::check_running`].
    ///
    /// # Errors
    /// Fails when the worker is still running or cannot be started.
    pub fn restart(&mut self) -> io::Result<()> {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            return Err(io::Error::other(
                "refusing to restart a running IPFS worker",
            ));
        }
        let (child, (stdin, stdout)) = spawn(&self.program, &self.args, &self.output)?;
        self.child = child;
        let ready = self.client.replace(stdout, stdin);
        self.starting = Some((ready, Instant::now() + STARTUP));
        Ok(())
    }

    /// Reports a stopped worker, or a restarted one that missed its deadline.
    ///
    /// # Errors
    /// Fails when the worker has stopped or did not become ready in time.
    pub fn check_running(&mut self) -> io::Result<()> {
        let exited = self.child.try_wait();
        self.check(exited)
    }

    fn check(&mut self, exited: io::Result<Option<ExitStatus>>) -> io::Result<()> {
        if let Some(status) = exited? {
            return Err(io::Error::other(format!(
                "the IPFS worker stopped with {status}; see {}",
                self.log.display()
            )));
        }
        let Some((ready, deadline)) = &self.starting else {
            return Ok(());
        };
        match ready.try_recv() {
            Ok(peer) => {
                self.peer = peer;
                self.starting = None;
                Ok(())
            }
            Err(TryRecvError::Empty) if Instant::now() < *deadline => Ok(()),
            Err(_) => {
                self.starting = None;
                Err(self.stop("did not become ready after a restart"))
            }
        }
    }
}

impl Drop for Managed {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Creates or checks the private repository, locks it, and opens the worker log.
fn prepare(repo: &Path) -> io::Result<(File, PathBuf, File)> {
    DirBuilder::new().recursive(true).mode(0o700).create(repo)?;
    private::directory(repo)?;
    for name in ["snoutwire.lock", "snoutwire.log", "identity", "ports"] {
        private::regular(&repo.join(name))?;
    }
    let lock = private::open(
        &repo.join("snoutwire.lock"),
        OpenOptions::new().create(true).read(true).write(true),
    )?;
    lock.try_lock().map_err(in_use)?;
    let log = repo.join("snoutwire.log");
    let output = private::open(&log, OpenOptions::new().create(true).append(true))
        .and_then(|output| bounded(&output, 0).map(|()| output))?;
    Ok((lock, log, output))
}

fn in_use(_: std::fs::TryLockError) -> io::Error {
    io::Error::other("another Snoutwire process uses this IPFS repository")
}

// The log is a diagnostic aid: rather than growing without bound, it restarts
// from empty once `incoming` more bytes would exceed the limit.
fn bounded(output: &File, incoming: u64) -> io::Result<()> {
    output.metadata().and_then(|metadata| {
        if metadata.len().saturating_add(incoming) > LOG_LIMIT {
            output.set_len(0)
        } else {
            Ok(())
        }
    })
}

fn append_log(output: &Mutex<File>, bytes: &[u8]) -> io::Result<()> {
    let mut output = output
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let bytes = &bytes[bytes.len().saturating_sub(LOG_LIMIT as usize)..];
    bounded(&output, bytes.len() as u64).and_then(|()| output.write_all(bytes))
}

fn drain_log(mut input: impl Read + Send + 'static, output: Arc<Mutex<File>>) -> io::Result<()> {
    thread::Builder::new()
        .name("snout-ipfs-log".into())
        .spawn(move || {
            let mut buffer = [0; 8192];
            loop {
                match input.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(len) => {
                        // Keep draining even if the disk is full: logging must not
                        // block the worker or allocate an unbounded output queue.
                        let _ = append_log(&output, &buffer[..len]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map(drop)
}

fn spawn(
    program: &Path,
    args: &[OsString],
    output: &Arc<Mutex<File>>,
) -> io::Result<(Child, (ChildStdin, ChildStdout))> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pipes = pipes(
        child.stdin.take(),
        child.stdout.take(),
        child.stderr.take(),
        output,
    );
    supervised(child, pipes)
}

fn pipes<I, O>(
    stdin: Option<I>,
    stdout: Option<O>,
    stderr: Option<impl Read + Send + 'static>,
    output: &Arc<Mutex<File>>,
) -> io::Result<(I, O)> {
    match (stdin, stdout, stderr) {
        (Some(stdin), Some(stdout), Some(stderr)) => {
            drain_log(stderr, Arc::clone(output)).map(|()| (stdin, stdout))
        }
        _ => Err(io::Error::other("missing IPFS worker pipes")),
    }
}

// A child whose pipes are not all held would block or go unheard: it is stopped
// rather than supervised.
fn supervised<T>(mut child: Child, pipes: io::Result<T>) -> io::Result<(Child, T)> {
    match pipes {
        Ok(pipes) => Ok((child, pipes)),
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::fs;

    // Reads are interrupted once, deliver one byte, then fail; dropping the
    // reader proves the drain thread left its loop.
    struct Flaky {
        reads: u8,
        fails: bool,
        finished: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Read for Flaky {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.reads += 1;
            match self.reads {
                1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                2 => {
                    buffer[0] = b'z';
                    Ok(1)
                }
                _ if self.fails => Err(io::Error::other("pipe failure")),
                _ => Ok(0),
            }
        }
    }
    impl Drop for Flaky {
        fn drop(&mut self) {
            self.finished
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn private_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("snout-ipfs-{name}-{}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("directory");
        root
    }

    #[test]
    #[allow(clippy::panic)]
    fn log_draining_survives_interruptions_failed_pipes_and_a_poisoned_lock() {
        let root = private_root("drain");
        let path = root.join("log");
        let file =
            private::open(&path, OpenOptions::new().create_new(true).append(true)).expect("log");
        let output = Arc::new(Mutex::new(file));
        for (fails, expected) in [(true, &b"z"[..]), (false, &b"zz"[..])] {
            let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
            drain_log(
                Flaky {
                    reads: 0,
                    fails,
                    finished: Arc::clone(&finished),
                },
                Arc::clone(&output),
            )
            .expect("drain thread");
            let mut drained = (0..400).map(|_| {
                thread::sleep(Duration::from_millis(5));
                finished.load(std::sync::atomic::Ordering::SeqCst)
            });
            assert_eq!(drained.find(|done| *done), Some(true));
            assert_eq!(fs::read(&path).expect("read"), expected);
        }
        assert!(pipes(None::<()>, None::<()>, None::<&[u8]>, &output).is_err());
        pipes(Some(()), Some(()), Some(&b""[..]), &output).expect("all pipes held");
        let child = Command::new("sleep")
            .arg("10")
            .stdout(Stdio::piped())
            .spawn()
            .expect("child");
        let pid = child.id();
        assert!(supervised(child, Err::<(), _>(io::Error::other("no pipes"))).is_err());
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        let child = Command::new("true").spawn().expect("child");
        let (mut child, ()) = supervised(child, Ok(())).expect("supervised");
        child.wait().expect("wait");
        let poisoning = Arc::clone(&output);
        let _ = thread::spawn(move || {
            let _held = poisoning.lock().expect("lock");
            panic!("poison the log lock");
        })
        .join();
        append_log(&output, b"after").expect("a poisoned lock still logs");
        assert_eq!(fs::read(&path).expect("read"), b"zzafter");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    /// A worker that reports ready as peer `p`, then idles.
    fn fake_worker() -> Vec<OsString> {
        let ready = r"printf '\000\000\000\016@\000\000\000\000\000\000\000\000\000\000\000\001p'";
        vec!["-c".into(), format!("{ready}; exec sleep 30").into()]
    }

    fn kill(managed: &mut Managed) {
        managed.child.kill().expect("kill");
        managed.child.wait().expect("wait");
    }

    #[test]
    fn a_worker_is_supervised_through_restarts() {
        let root = private_root("supervised");
        let repo = root.join("repo");
        let sh = Path::new("/bin/sh");
        let mut managed = Managed::start(&repo, sh, &fake_worker()).expect("start");
        assert_eq!(managed.peer(), "p");
        managed.check_running().expect("running");
        assert!(managed.restart().is_err(), "still running");
        assert!(Managed::start(&repo, sh, &fake_worker()).is_err(), "locked");
        kill(&mut managed);
        assert!(managed.check_running().is_err(), "stopped");
        managed.peer = String::new();
        managed.restart().expect("restart");
        let ready = (0..400).any(|_| {
            thread::sleep(Duration::from_millis(5));
            managed.check_running().is_ok() && managed.starting.is_none()
        });
        assert!(ready);
        assert_eq!(managed.peer(), "p");
        let (_pending, starting) = std::sync::mpsc::channel();
        managed.starting = Some((starting, Instant::now() + Duration::from_secs(60)));
        managed.check_running().expect("still starting");
        assert!(managed.starting.is_some());
        let (_never, late) = std::sync::mpsc::channel();
        managed.starting = Some((late, Instant::now()));
        assert!(managed.check_running().is_err(), "missed its deadline");
        assert!(managed.starting.is_none());
        assert!(managed.check(Err(io::Error::other("wait failed"))).is_err());
        managed.program = root.join("missing");
        assert!(managed.restart().is_err(), "cannot spawn");
        drop(managed);
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn a_worker_that_never_reports_ready_is_stopped() {
        let root = private_root("late");
        let args = ["-c".into(), "exec sleep 30".into()];
        let started = Managed::start_within(
            &root.join("repo"),
            Path::new("/bin/sh"),
            &args,
            Duration::from_millis(50),
        );
        let error = started.err().expect("timed out");
        assert!(
            error.to_string().contains("did not become ready"),
            "{error}"
        );
        let missing = Managed::start(&root.join("repo"), &root.join("missing"), &[]);
        assert!(missing.is_err());
        let args = ["-c".into(), "exit 0".into()];
        let started = Managed::start(&root.join("repo"), Path::new("/bin/sh"), &args);
        let error = started.err().expect("exited");
        assert!(error.to_string().contains("stopped"), "{error}");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn unsafe_repositories_are_refused() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = private_root("unsafe");
        let public = root.join("public");
        DirBuilder::new()
            .mode(0o755)
            .create(&public)
            .expect("public");
        fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).expect("mode");
        assert!(prepare(&public).is_err());
        assert!(
            prepare(Path::new("/dev/null/repo")).is_err(),
            "not creatable"
        );
        let linked = root.join("linked");
        DirBuilder::new()
            .mode(0o700)
            .create(&linked)
            .expect("linked");
        symlink("/dev/null", linked.join("identity")).expect("symlink");
        assert!(prepare(&linked).is_err());
        for name in ["snoutwire.lock", "snoutwire.log"] {
            let repo = root.join(name);
            DirBuilder::new().mode(0o700).create(&repo).expect("repo");
            fs::write(repo.join(name), b"").expect("file");
            fs::set_permissions(repo.join(name), fs::Permissions::from_mode(0o400)).expect("mode");
            assert!(prepare(&repo).is_err(), "read-only {name}");
        }
        let held = prepare(&root.join("held")).expect("first");
        assert!(prepare(&root.join("held")).is_err(), "in use");
        drop(held);
        prepare(&root.join("held")).expect("released");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn worker_logs_are_bounded() {
        let root = private_root("log");
        let path = root.join("log");
        let file =
            private::open(&path, OpenOptions::new().create_new(true).append(true)).expect("log");
        let output = Arc::new(Mutex::new(file));
        append_log(&output, b"old").expect("append");
        append_log(&output, &vec![b'x'; LOG_LIMIT as usize + 100]).expect("cap");
        assert_eq!(fs::metadata(&path).expect("metadata").len(), LOG_LIMIT);
        append_log(&output, b"new").expect("wrap");
        assert_eq!(fs::read(&path).expect("read"), b"new");
        fs::remove_dir_all(&root).expect("cleanup");
    }
}
