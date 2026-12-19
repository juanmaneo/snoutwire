// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The VPN side of the worker protocol. Every clone of [`Ipfs`] shares one link,
//! which a supervisor can replace when it restarts the worker: requests and new
//! subscriptions then go to the new worker, and the subscriptions of the old one end.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use crate::wire::{self, Reply, Request};
use crate::{IpfsError, checked_cid};

const QUICK: Duration = Duration::from_secs(20);
const SLOW: Duration = Duration::from_secs(60);
/// Messages a subscription holds before newer ones are dropped.
pub const SUBSCRIPTION_QUEUE: usize = 256;

/// One message delivered on a subscribed topic, with the peer that wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub data: Vec<u8>,
}

/// A handle on the IPFS worker. Cloning it shares the link.
#[derive(Clone)]
pub struct Ipfs {
    link: Arc<Mutex<Arc<Link>>>,
}

struct Link {
    writer: Mutex<Box<dyn Write + Send>>,
    waiting: Mutex<HashMap<u64, SyncSender<Reply>>>,
    subscribers: Mutex<HashMap<u64, SyncSender<Message>>>,
    next: AtomicU64,
    closed: AtomicBool,
}

/// The messages of one subscription, until the worker stops.
pub struct Subscription {
    messages: Receiver<Message>,
    id: u64,
    link: Arc<Link>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Link {
    fn start(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
    ) -> (Arc<Self>, Receiver<String>) {
        let link = Arc::new(Self {
            writer: Mutex::new(Box::new(writer)),
            waiting: Mutex::new(HashMap::new()),
            subscribers: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            closed: AtomicBool::new(false),
        });
        let (ready, readiness) = mpsc::sync_channel(1);
        let reading = Arc::clone(&link);
        let started = thread::Builder::new()
            .name("snout-ipfs-link".into())
            .spawn(move || reading.read(reader, &ready));
        link.closed_unless(&started);
        (link, readiness)
    }

    /// Without a reading thread nothing would ever answer, so the link starts closed.
    fn closed_unless<T>(&self, started: &std::io::Result<T>) {
        if started.is_err() {
            self.close();
        }
    }

    fn read(&self, mut reader: impl Read, ready: &SyncSender<String>) {
        while let Ok(Some(frame)) = wire::read_frame(&mut reader) {
            let Ok((id, reply)) = Reply::decode(&frame) else {
                break;
            };
            match reply {
                Reply::Ready { peer } => {
                    let _ = ready.try_send(peer);
                }
                // A dropped subscription removes itself, so a full queue is the only
                // refusal: the message is dropped.
                Reply::Message { from, data } => {
                    if let Some(subscriber) = locked(&self.subscribers).get(&id) {
                        let _ = subscriber.try_send(Message { from, data });
                    }
                }
                reply => {
                    if let Some(waiter) = locked(&self.waiting).remove(&id) {
                        let _ = waiter.try_send(reply);
                    }
                }
            }
        }
        self.close();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        locked(&self.waiting).clear();
        locked(&self.subscribers).clear();
    }

    fn send(&self, id: u64, request: &Request) -> Result<(), IpfsError> {
        wire::write_frame(&mut **locked(&self.writer), &request.encode(id)).map_err(IpfsError::Io)
    }

    fn exchange(&self, id: u64, request: &Request, timeout: Duration) -> Result<Reply, IpfsError> {
        let (sender, reply) = mpsc::sync_channel(1);
        locked(&self.waiting).insert(id, sender);
        // A close between the insertion and this check has already cleared the map.
        if self.closed.load(Ordering::SeqCst) {
            locked(&self.waiting).remove(&id);
            return Err(IpfsError::Closed);
        }
        if let Err(error) = self.send(id, request) {
            locked(&self.waiting).remove(&id);
            return Err(error);
        }
        match reply.recv_timeout(timeout) {
            Ok(Reply::Failed(reason)) => Err(IpfsError::Refused(reason)),
            Ok(reply) => Ok(reply),
            Err(RecvTimeoutError::Timeout) => {
                locked(&self.waiting).remove(&id);
                Err(IpfsError::Timeout(timeout.as_secs()))
            }
            Err(RecvTimeoutError::Disconnected) => Err(IpfsError::Closed),
        }
    }

    fn id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }
}

fn unexpected(reply: &Reply) -> IpfsError {
    IpfsError::Malformed(format!("unexpected answer {reply:?}"))
}

impl Ipfs {
    /// Talks to a worker through `reader` and `writer`. The receiver yields the
    /// worker's peer id once it is ready.
    pub fn over(
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
    ) -> (Self, Receiver<String>) {
        let (link, ready) = Link::start(reader, writer);
        (
            Self {
                link: Arc::new(Mutex::new(link)),
            },
            ready,
        )
    }

    /// Moves every clone to a new worker. The subscriptions of the old one end.
    pub fn replace(
        &self,
        reader: impl Read + Send + 'static,
        writer: impl Write + Send + 'static,
    ) -> Receiver<String> {
        let (link, ready) = Link::start(reader, writer);
        let old = std::mem::replace(&mut *locked(&self.link), link);
        old.close();
        ready
    }

    fn current(&self) -> Arc<Link> {
        Arc::clone(&locked(&self.link))
    }

    fn call(&self, request: &Request, timeout: Duration) -> Result<Reply, IpfsError> {
        let link = self.current();
        let id = link.id();
        link.exchange(id, request, timeout)
    }

    /// Publishes `data` on `topic`. Without subscribed peers the message is dropped.
    ///
    /// # Errors
    /// Fails when the worker is gone, refuses the message, or does not answer.
    pub fn publish(&self, topic: &[u8], data: &[u8]) -> Result<(), IpfsError> {
        let request = Request::Publish {
            topic: topic.to_vec(),
            data: data.to_vec(),
        };
        match self.call(&request, QUICK)? {
            Reply::Done => Ok(()),
            reply => Err(unexpected(&reply)),
        }
    }

    /// Opens the stream of messages on `topic`, from this moment on.
    ///
    /// # Errors
    /// Fails when the worker is gone, refuses the topic, or does not answer.
    pub fn subscribe(&self, topic: &[u8]) -> Result<Subscription, IpfsError> {
        let link = self.current();
        let id = link.id();
        let (sender, messages) = mpsc::sync_channel(SUBSCRIPTION_QUEUE);
        locked(&link.subscribers).insert(id, sender);
        let subscription = Subscription {
            messages,
            id,
            link: Arc::clone(&link),
        };
        let request = Request::Subscribe {
            topic: topic.to_vec(),
        };
        match link.exchange(id, &request, QUICK)? {
            Reply::Done => Ok(subscription),
            reply => Err(unexpected(&reply)),
        }
    }

    /// Stores `data` in the worker, served to the group's peers, and returns its CID.
    ///
    /// # Errors
    /// Fails when the worker is gone, refuses the content, or answers no plain CID.
    pub fn add(&self, data: &[u8]) -> Result<String, IpfsError> {
        match self.call(
            &Request::Add {
                data: data.to_vec(),
            },
            QUICK,
        )? {
            Reply::Cid(cid) => checked_cid(&cid).map(str::to_owned),
            reply => Err(unexpected(&reply)),
        }
    }

    /// Fetches the content of `cid` from the peer `from`, refusing more than
    /// `limit` bytes. The worker checks the content against the CID.
    ///
    /// # Errors
    /// Fails for a malformed CID, a refusal, no answer, or content over `limit`.
    pub fn cat(&self, cid: &str, limit: usize, from: &str) -> Result<Vec<u8>, IpfsError> {
        let request = Request::Cat {
            cid: checked_cid(cid)?.to_owned(),
            limit: u32::try_from(limit).unwrap_or(u32::MAX),
            from: from.to_owned(),
        };
        match self.call(&request, SLOW)? {
            Reply::Data(data) if data.len() > limit => Err(IpfsError::TooLarge { limit }),
            Reply::Data(data) => Ok(data),
            reply => Err(unexpected(&reply)),
        }
    }

    /// Announces `cid` on the DHT. The worker queues the work and answers at once.
    ///
    /// # Errors
    /// Fails for a malformed CID, a refusal, or no answer.
    pub fn provide(&self, cid: &str) -> Result<(), IpfsError> {
        let request = Request::Provide {
            cid: checked_cid(cid)?.to_owned(),
        };
        match self.call(&request, QUICK)? {
            Reply::Done => Ok(()),
            reply => Err(unexpected(&reply)),
        }
    }

    /// Looks up the providers of `cid` on the DHT, dials them, and returns the
    /// peer ids that are connected afterwards.
    ///
    /// # Errors
    /// Fails for a malformed CID, a refusal, or no answer.
    pub fn find(&self, cid: &str) -> Result<Vec<String>, IpfsError> {
        let request = Request::Find {
            cid: checked_cid(cid)?.to_owned(),
        };
        match self.call(&request, SLOW)? {
            Reply::Peers(peers) => Ok(peers),
            reply => Err(unexpected(&reply)),
        }
    }
}

impl Iterator for Subscription {
    type Item = Message;

    fn next(&mut self) -> Option<Message> {
        self.messages.recv().ok()
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        locked(&self.link.subscribers).remove(&self.id);
        if !self.link.closed.load(Ordering::SeqCst) {
            let _ = self.link.send(self.id, &Request::Unsubscribe);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::{self, PipeWriter};

    use super::*;

    /// A worker that answers each request with `answer`, or not at all for `None`.
    /// Before every answer it sends a reply and a message nobody waits for.
    fn fake(answer: fn(&Request) -> Option<Reply>) -> (Ipfs, Receiver<String>) {
        let (requests, to_worker) = io::pipe().expect("pipe");
        let (from_worker, mut replies) = io::pipe().expect("pipe");
        thread::spawn(move || {
            let mut requests = requests;
            send(&mut replies, 0, &Reply::Ready { peer: "me".into() });
            while let Ok(Some(frame)) = wire::read_frame(&mut requests) {
                let (id, request) = Request::decode(&frame).expect("request");
                if let Some(reply) = answer(&request) {
                    send(&mut replies, id + 1000, &Reply::Done);
                    let stray = Reply::Message {
                        from: "x".into(),
                        data: vec![1],
                    };
                    send(&mut replies, id + 1000, &stray);
                    send(&mut replies, id, &reply);
                    if matches!(request, Request::Subscribe { .. }) {
                        let message = Reply::Message {
                            from: "peer".into(),
                            data: vec![2],
                        };
                        send(&mut replies, id, &message);
                    }
                }
            }
        });
        Ipfs::over(from_worker, to_worker)
    }

    fn send(out: &mut PipeWriter, id: u64, reply: &Reply) {
        let _ = wire::write_frame(out, &reply.encode(id));
    }

    fn wrong(request: &Request) -> Option<Reply> {
        Some(match request {
            Request::Find { .. } => Reply::Done,
            _ => Reply::Peers(Vec::new()),
        })
    }

    fn silent(_: &Request) -> Option<Reply> {
        None
    }

    fn right(request: &Request) -> Option<Reply> {
        Some(match request {
            Request::Add { .. } => Reply::Cid(CID.into()),
            Request::Cat { .. } => Reply::Data(vec![0; 5]),
            Request::Find { .. } => Reply::Peers(vec!["p".into()]),
            _ => Reply::Done,
        })
    }

    fn refuse(_: &Request) -> Option<Reply> {
        Some(Reply::Failed("no".into()))
    }

    const CID: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";

    fn malformed<T>(result: Result<T, IpfsError>) -> bool {
        matches!(result, Err(IpfsError::Malformed(_)))
    }

    #[test]
    fn unexpected_answers_are_refused() {
        let (ipfs, ready) = fake(wrong);
        assert_eq!(ready.recv().expect("ready"), "me");
        assert!(malformed(ipfs.publish(b"t", b"d")));
        assert!(malformed(ipfs.subscribe(b"t")));
        assert!(malformed(ipfs.add(b"d")));
        assert!(malformed(ipfs.cat(CID, 10, "p")));
        assert!(malformed(ipfs.provide(CID)));
        assert!(malformed(ipfs.find(CID)));
    }

    #[test]
    fn expected_answers_are_returned() {
        let (ipfs, _) = fake(right);
        assert!(ipfs.publish(b"t", b"d").is_ok());
        assert_eq!(ipfs.add(b"d").expect("a cid"), CID);
        assert_eq!(ipfs.cat(CID, 10, "p").expect("content"), [0; 5]);
        assert!(matches!(
            ipfs.cat(CID, 4, "p"),
            Err(IpfsError::TooLarge { limit: 4 })
        ));
        assert!(ipfs.provide(CID).is_ok());
        assert_eq!(ipfs.find(CID).expect("peers"), ["p"]);
        let mut subscription = ipfs.subscribe(b"t").expect("subscribed");
        let message = subscription.next().expect("a message");
        assert_eq!((message.from.as_str(), message.data), ("peer", vec![2]));
        // Moving to another worker ends the subscription without telling the old one.
        let (input, _keep_open) = io::pipe().expect("pipe");
        let _ = ipfs.replace(input, io::sink());
        assert!(subscription.next().is_none());
        drop(subscription);
    }

    #[test]
    fn a_refusal_is_reported() {
        let (ipfs, _) = fake(refuse);
        let refused = |result: Result<(), IpfsError>| matches!(result, Err(IpfsError::Refused(reason)) if reason == "no");
        assert!(refused(ipfs.publish(b"t", b"d")));
        assert!(refused(ipfs.subscribe(b"t").map(drop)));
        assert!(refused(ipfs.add(b"d").map(drop)));
        assert!(refused(ipfs.cat(CID, 10, "p").map(drop)));
        assert!(refused(ipfs.provide(CID)));
        assert!(refused(ipfs.find(CID).map(drop)));
    }

    #[test]
    fn a_worker_that_hangs_up_mid_call_closes_the_call() {
        let (mut requests, to_worker) = io::pipe().expect("pipe");
        let (from_worker, replies) = io::pipe().expect("pipe");
        let worker = thread::spawn(move || {
            let _ = wire::read_frame(&mut requests);
            drop(replies);
        });
        let (ipfs, _) = Ipfs::over(from_worker, to_worker);
        assert!(matches!(ipfs.publish(b"t", b"d"), Err(IpfsError::Closed)));
        worker.join().expect("worker");
    }

    #[test]
    fn a_malformed_reply_closes_the_link() {
        let (from_worker, mut replies) = io::pipe().expect("pipe");
        let (ipfs, _) = Ipfs::over(from_worker, io::sink());
        wire::write_frame(&mut replies, &[0xff; 9]).expect("a frame");
        let link = ipfs.current();
        while !link.closed.load(Ordering::SeqCst) {
            thread::yield_now();
        }
        assert!(matches!(ipfs.add(b"d"), Err(IpfsError::Closed)));
    }

    #[test]
    fn bad_cids_never_reach_the_worker() {
        let (ipfs, _) = fake(silent);
        assert!(malformed(ipfs.cat("no/pe", 1, "p")));
        assert!(malformed(ipfs.provide("no/pe")));
        assert!(malformed(ipfs.find("no/pe")));
    }

    #[test]
    fn a_silent_worker_times_out() {
        let (ipfs, _) = fake(silent);
        let link = ipfs.current();
        let id = link.id();
        let answer = link.exchange(id, &Request::Unsubscribe, Duration::from_millis(20));
        assert!(matches!(answer, Err(IpfsError::Timeout(0))));
        assert!(locked(&link.waiting).is_empty());
    }

    struct Broken;

    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_failed_write_is_reported() {
        let (input, keep_open) = io::pipe().expect("pipe");
        let (ipfs, _) = Ipfs::over(input, Broken);
        assert!(matches!(ipfs.publish(b"t", b"d"), Err(IpfsError::Io(_))));
        assert!(locked(&ipfs.current().waiting).is_empty());
        Broken.flush().expect("flush");
        drop(keep_open);
    }

    #[test]
    fn a_link_without_a_reader_is_closed() {
        let (input, _keep_open) = io::pipe().expect("pipe");
        let (ipfs, _) = Ipfs::over(input, Broken);
        let link = ipfs.current();
        link.closed_unless(&Ok(()));
        assert!(!link.closed.load(Ordering::SeqCst));
        link.closed_unless::<()>(&Err(io::Error::other("no threads")));
        assert!(matches!(ipfs.publish(b"t", b"d"), Err(IpfsError::Closed)));
    }
}
