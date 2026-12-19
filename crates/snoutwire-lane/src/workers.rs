// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use std::any::Any;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use snoutwire_core::{Clock, Func, Source};

use crate::error::WorkerError;
use crate::stats::NodeStats;
use crate::worker::Worker;

struct WorkerThread {
    name: &'static str,
    // Taken when joined, so the entry keeps its published counts afterwards.
    handle: Option<JoinHandle<()>>,
    published: Arc<Mutex<Vec<NodeStats>>>,
}

/// The running workers of a process, sharing one clock and one stop signal.
pub struct Workers<C> {
    clock: Arc<C>,
    stop: Arc<AtomicBool>,
    threads: Vec<WorkerThread>,
}

impl<C> Workers<C> {
    #[must_use]
    pub fn new(clock: C) -> Self {
        Self {
            clock: Arc::new(clock),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
        }
    }

    /// The published counts of every worker, in spawn order. Counts are as of
    /// each worker's last publication, at most `METRICS_PUBLISH_NS` old.
    #[must_use]
    pub fn snapshot(&self) -> Vec<NodeStats> {
        self.threads
            .iter()
            .flat_map(|thread| {
                thread
                    .published
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            })
            .collect()
    }
}

impl<C: Clock + 'static> Workers<C> {
    /// Starts the worker on its own thread. A worker that cannot start stops
    /// the workers already running, and that failure is reported.
    pub fn spawn<S, F>(&mut self, worker: Worker<S, F>) -> Result<(), WorkerError>
    where
        S: Source + Send + 'static,
        F: Func + Send + 'static,
    {
        let name = worker.name;
        let published = Arc::clone(&worker.published);
        let clock = Arc::clone(&self.clock);
        let stop = Arc::clone(&self.stop);
        let spawn = if name.contains('\0') {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "worker name contains an interior NUL byte",
            ))
        } else {
            thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || worker.run(clock, stop))
        };
        match spawn {
            Ok(handle) => {
                self.threads.push(WorkerThread {
                    name,
                    handle: Some(handle),
                    published,
                });
                Ok(())
            }
            Err(error) => {
                let failure = WorkerError::ThreadSpawn {
                    worker: name,
                    message: error.to_string(),
                };
                // A panic met while stopping the running workers outranks the failure.
                self.stop().and(Err(failure))
            }
        }
    }

    /// Signals every worker to stop and joins them, reporting the first one
    /// that panicked. Calling again carries on with the workers not yet
    /// joined, so no panic is lost.
    pub fn stop(&mut self) -> Result<(), WorkerError> {
        self.stop.store(true, Ordering::SeqCst);
        for thread in &mut self.threads {
            if let Some(handle) = thread.handle.take() {
                handle
                    .join()
                    .map_err(|payload| WorkerError::WorkerPanicked {
                        worker: thread.name,
                        message: panic_message(payload.as_ref()),
                    })?;
            }
        }
        Ok(())
    }
}

impl<C> Drop for Workers<C> {
    // Threads left behind would spin for the rest of the process; they are
    // only signalled here, never joined, so dropping cannot block or fail.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    match (
        payload.downcast_ref::<&str>(),
        payload.downcast_ref::<String>(),
    ) {
        (Some(text), _) => (*text).to_owned(),
        (None, Some(text)) => text.clone(),
        (None, None) => "non-string panic payload".to_owned(),
    }
}
