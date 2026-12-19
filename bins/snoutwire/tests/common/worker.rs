// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
// A fake IPFS worker: it speaks the worker protocol over a socket pair, answers
// each request with what the test asks for, and shows the test every request.

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use snoutwire_ipfs::Ipfs;
use snoutwire_ipfs::wire::{self, Reply, Request};

pub enum Answer {
    Reply(Reply),
    // For a subscription: accepted, then these messages as (from, data). The
    // subscription stays open until the worker stops or restarts.
    Messages(Vec<(String, Vec<u8>)>),
    Silent,
}

pub fn done() -> Answer {
    Answer::Reply(Reply::Done)
}

pub fn failed(reason: &str) -> Answer {
    Answer::Reply(Reply::Failed(reason.into()))
}

// What a plain worker answers: every request succeeds, with nothing to show.
pub fn accept(request: &Request) -> Answer {
    match request {
        Request::Add { .. } => Answer::Reply(Reply::Cid("bafytest".into())),
        Request::Cat { .. } => failed("not found"),
        Request::Find { .. } => Answer::Reply(Reply::Peers(Vec::new())),
        Request::Subscribe { .. } => Answer::Messages(Vec::new()),
        _ => done(),
    }
}

type Answerer = Arc<Mutex<dyn FnMut(&Request) -> Answer + Send>>;

pub struct Fake {
    pub ipfs: Ipfs,
    answer: Answerer,
    seen: Sender<Request>,
    current: Mutex<UnixStream>,
}

pub fn worker(
    answer: impl FnMut(&Request) -> Answer + Send + 'static,
) -> (Fake, Receiver<Request>) {
    let answer: Answerer = Arc::new(Mutex::new(answer));
    let (seen, requests) = mpsc::channel();
    let (ours, theirs) = UnixStream::pair().expect("socket pair");
    let (ipfs, _ready) = Ipfs::over(ours.try_clone().expect("socket"), ours);
    let current = Mutex::new(theirs.try_clone().expect("socket"));
    spawn(theirs, &answer, &seen);
    (
        Fake {
            ipfs,
            answer,
            seen,
            current,
        },
        requests,
    )
}

// A worker that has already stopped.
pub fn gone() -> Ipfs {
    Ipfs::over(io::empty(), io::sink()).0
}

impl Fake {
    // Moves the client to a new worker, as a supervisor does after a crash: the
    // subscriptions of the old worker end.
    pub fn restart(&self) {
        let (ours, theirs) = UnixStream::pair().expect("socket pair");
        spawn(
            theirs.try_clone().expect("socket"),
            &self.answer,
            &self.seen,
        );
        let old = std::mem::replace(
            &mut *self.current.lock().unwrap_or_else(PoisonError::into_inner),
            theirs,
        );
        let _ = self.ipfs.replace(ours.try_clone().expect("socket"), ours);
        let _ = old.shutdown(Shutdown::Both);
    }
}

fn spawn(stream: UnixStream, answer: &Answerer, seen: &Sender<Request>) {
    let (answer, seen) = (Arc::clone(answer), seen.clone());
    thread::spawn(move || serve(stream, &answer, &seen));
}

fn serve(mut stream: UnixStream, answer: &Answerer, seen: &Sender<Request>) {
    let mut writer = stream.try_clone().expect("socket");
    let ready = Reply::Ready {
        peer: "fake".into(),
    };
    let _ = wire::write_frame(&mut writer, &ready.encode(0));
    while let Ok(Some(frame)) = wire::read_frame(&mut stream) {
        let (id, request) = Request::decode(&frame).expect("a well-formed request");
        let answered = if request == Request::Unsubscribe {
            Answer::Silent
        } else {
            (answer.lock().unwrap_or_else(PoisonError::into_inner))(&request)
        };
        // The test sees the request before its reply, so it has seen it when the
        // call that made it returns.
        let _ = seen.send(request);
        let replies = match answered {
            Answer::Reply(reply) => vec![reply],
            Answer::Messages(messages) => std::iter::once(Reply::Done)
                .chain(
                    messages
                        .into_iter()
                        .map(|(from, data)| Reply::Message { from, data }),
                )
                .collect(),
            Answer::Silent => Vec::new(),
        };
        for reply in replies {
            if wire::write_frame(&mut writer, &reply.encode(id)).is_err() {
                return;
            }
        }
    }
}
