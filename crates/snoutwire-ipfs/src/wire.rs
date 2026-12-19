// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
//! The framed protocol between the VPN and its IPFS worker, over the worker's
//! standard input and output. A frame is a big-endian `u32` length, then a tag,
//! a big-endian `u64` request or subscription id, and the fields of the tag.
//! Byte strings are a big-endian `u32` length followed by their bytes.
use std::io::{self, Read, Write};

/// The largest frame either side accepts: room for the largest content plus fields.
pub const MAX_FRAME: usize = crate::MAX_CONTENT + 4096;

/// What the VPN asks of the worker. The frame id names the request; for
/// `Subscribe` and `Unsubscribe` it names the subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Publish {
        topic: Vec<u8>,
        data: Vec<u8>,
    },
    Subscribe {
        topic: Vec<u8>,
    },
    Unsubscribe,
    Add {
        data: Vec<u8>,
    },
    Cat {
        cid: String,
        limit: u32,
        from: String,
    },
    Provide {
        cid: String,
    },
    Find {
        cid: String,
    },
}

/// What the worker sends back. `Ready` comes first, once, with id 0; `Message`
/// carries the id of the subscription it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Ready { peer: String },
    Done,
    Failed(String),
    Cid(String),
    Data(Vec<u8>),
    Peers(Vec<String>),
    Message { from: String, data: Vec<u8> },
}

const PUBLISH: u8 = 1;
const SUBSCRIBE: u8 = 2;
const UNSUBSCRIBE: u8 = 3;
const ADD: u8 = 4;
const CAT: u8 = 5;
const PROVIDE: u8 = 6;
const FIND: u8 = 7;
const READY: u8 = 64;
const DONE: u8 = 65;
const FAILED: u8 = 66;
const CID: u8 = 67;
const DATA: u8 = 68;
const PEERS: u8 = 69;
const MESSAGE: u8 = 70;

#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn new(tag: u8, id: u64) -> Self {
        let mut bytes = Vec::with_capacity(64);
        bytes.push(tag);
        bytes.extend_from_slice(&id.to_be_bytes());
        Self(bytes)
    }

    fn bytes(mut self, value: &[u8]) -> Self {
        self.0
            .extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
        self.0.extend_from_slice(value);
        self
    }

    fn number(mut self, value: u32) -> Self {
        self.0.extend_from_slice(&value.to_be_bytes());
        self
    }
}

struct Decoder<'a>(&'a [u8]);

impl<'a> Decoder<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < len {
            return Err(malformed("a frame ends early"));
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    fn number(&mut self) -> io::Result<u32> {
        let mut raw = [0; 4];
        raw.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(raw))
    }

    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.number()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn text(&mut self) -> io::Result<String> {
        String::from_utf8(self.bytes()?).map_err(|_| malformed("a text field is not UTF-8"))
    }

    fn finish<T>(self, value: T) -> io::Result<T> {
        if self.0.is_empty() {
            Ok(value)
        } else {
            Err(malformed("a frame has trailing bytes"))
        }
    }
}

fn malformed(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

fn header(frame: &[u8]) -> io::Result<(u8, u64, Decoder<'_>)> {
    let mut decoder = Decoder(frame);
    let tag = decoder.take(1)?[0];
    let mut id = [0; 8];
    id.copy_from_slice(decoder.take(8)?);
    Ok((tag, u64::from_be_bytes(id), decoder))
}

impl Request {
    #[must_use]
    pub fn encode(&self, id: u64) -> Vec<u8> {
        match self {
            Self::Publish { topic, data } => Encoder::new(PUBLISH, id).bytes(topic).bytes(data),
            Self::Subscribe { topic } => Encoder::new(SUBSCRIBE, id).bytes(topic),
            Self::Unsubscribe => Encoder::new(UNSUBSCRIBE, id),
            Self::Add { data } => Encoder::new(ADD, id).bytes(data),
            Self::Cat { cid, limit, from } => Encoder::new(CAT, id)
                .bytes(cid.as_bytes())
                .number(*limit)
                .bytes(from.as_bytes()),
            Self::Provide { cid } => Encoder::new(PROVIDE, id).bytes(cid.as_bytes()),
            Self::Find { cid } => Encoder::new(FIND, id).bytes(cid.as_bytes()),
        }
        .0
    }

    /// # Errors
    /// Fails for an unknown tag, a short or overlong frame, or text that is not UTF-8.
    pub fn decode(frame: &[u8]) -> io::Result<(u64, Self)> {
        let (tag, id, mut fields) = header(frame)?;
        let request = match tag {
            PUBLISH => Self::Publish {
                topic: fields.bytes()?,
                data: fields.bytes()?,
            },
            SUBSCRIBE => Self::Subscribe {
                topic: fields.bytes()?,
            },
            UNSUBSCRIBE => Self::Unsubscribe,
            ADD => Self::Add {
                data: fields.bytes()?,
            },
            CAT => Self::Cat {
                cid: fields.text()?,
                limit: fields.number()?,
                from: fields.text()?,
            },
            PROVIDE => Self::Provide {
                cid: fields.text()?,
            },
            FIND => Self::Find {
                cid: fields.text()?,
            },
            _ => return Err(malformed("unknown request")),
        };
        fields.finish((id, request))
    }
}

impl Reply {
    #[must_use]
    pub fn encode(&self, id: u64) -> Vec<u8> {
        match self {
            Self::Ready { peer } => Encoder::new(READY, id).bytes(peer.as_bytes()),
            Self::Done => Encoder::new(DONE, id),
            Self::Failed(reason) => Encoder::new(FAILED, id).bytes(reason.as_bytes()),
            Self::Cid(cid) => Encoder::new(CID, id).bytes(cid.as_bytes()),
            Self::Data(data) => Encoder::new(DATA, id).bytes(data),
            Self::Peers(peers) => peers.iter().fold(
                Encoder::new(PEERS, id).number(u32::try_from(peers.len()).unwrap_or(u32::MAX)),
                |encoder, peer| encoder.bytes(peer.as_bytes()),
            ),
            Self::Message { from, data } => {
                Encoder::new(MESSAGE, id).bytes(from.as_bytes()).bytes(data)
            }
        }
        .0
    }

    /// # Errors
    /// Fails for an unknown tag, a short or overlong frame, or text that is not UTF-8.
    pub fn decode(frame: &[u8]) -> io::Result<(u64, Self)> {
        let (tag, id, mut fields) = header(frame)?;
        let reply = match tag {
            READY => Self::Ready {
                peer: fields.text()?,
            },
            DONE => Self::Done,
            FAILED => Self::Failed(fields.text()?),
            CID => Self::Cid(fields.text()?),
            DATA => Self::Data(fields.bytes()?),
            PEERS => {
                let count = fields.number()?;
                let mut peers = Vec::new();
                for _ in 0..count {
                    peers.push(fields.text()?);
                }
                Self::Peers(peers)
            }
            MESSAGE => Self::Message {
                from: fields.text()?,
                data: fields.bytes()?,
            },
            _ => return Err(malformed("unknown reply")),
        };
        fields.finish((id, reply))
    }
}

/// Writes one frame. The caller serializes writers.
///
/// # Errors
/// Fails when the frame is over [`MAX_FRAME`] or the write fails.
pub fn write_frame(out: &mut dyn Write, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(malformed("a frame is over the size limit"));
    }
    let mut bytes = Vec::with_capacity(frame.len() + 4);
    bytes.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    bytes.extend_from_slice(frame);
    out.write_all(&bytes)?;
    out.flush()
}

/// Reads one frame; `None` at a clean end of the stream.
///
/// # Errors
/// Fails for a frame over [`MAX_FRAME`], a stream cut inside a frame, or a failed read.
pub fn read_frame(input: &mut dyn Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    let mut filled = 0;
    while filled < 4 {
        match input.read(&mut length[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_FRAME {
        return Err(malformed("a frame is over the size limit"));
    }
    let mut frame = vec![0; length];
    input.read_exact(&mut frame)?;
    Ok(Some(frame))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_replies_round_trip() {
        let requests = [
            Request::Publish {
                topic: b"t".to_vec(),
                data: vec![1, 2],
            },
            Request::Subscribe {
                topic: b"t".to_vec(),
            },
            Request::Unsubscribe,
            Request::Add { data: vec![9; 10] },
            Request::Cat {
                cid: "bafk".into(),
                limit: 7,
                from: "12D3".into(),
            },
            Request::Provide { cid: "bafk".into() },
            Request::Find { cid: "bafk".into() },
        ];
        for (id, request) in requests.into_iter().enumerate() {
            let frame = request.encode(id as u64);
            assert_eq!(
                Request::decode(&frame).expect("request"),
                (id as u64, request)
            );
        }
        let replies = [
            Reply::Ready { peer: "p".into() },
            Reply::Done,
            Reply::Failed("no".into()),
            Reply::Cid("bafk".into()),
            Reply::Data(vec![3; 3]),
            Reply::Peers(vec!["a".into(), "b".into()]),
            Reply::Message {
                from: "a".into(),
                data: vec![4],
            },
        ];
        for (id, reply) in replies.into_iter().enumerate() {
            let frame = reply.encode(id as u64);
            assert_eq!(Reply::decode(&frame).expect("reply"), (id as u64, reply));
        }
    }

    #[test]
    fn malformed_frames_are_refused() {
        assert!(Request::decode(&[]).is_err());
        assert!(Request::decode(&Encoder::new(99, 0).0).is_err());
        assert!(Reply::decode(&Encoder::new(99, 0).0).is_err());
        let mut trailing = Reply::Done.encode(1);
        trailing.push(0);
        assert!(Reply::decode(&trailing).is_err());
        let short = Encoder::new(PUBLISH, 0).number(10).0;
        assert!(Request::decode(&short).is_err());
        let not_text = Encoder::new(FAILED, 0).bytes(&[0xff]).0;
        assert!(Reply::decode(&not_text).is_err());
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::Publish {
                topic: b"t".to_vec(),
                data: vec![1, 2],
            },
            Request::Subscribe {
                topic: b"t".to_vec(),
            },
            Request::Add { data: vec![9] },
            Request::Cat {
                cid: "c".into(),
                limit: 7,
                from: "f".into(),
            },
            Request::Provide { cid: "c".into() },
            Request::Find { cid: "c".into() },
        ]
    }

    fn replies() -> Vec<Reply> {
        vec![
            Reply::Ready { peer: "p".into() },
            Reply::Failed("no".into()),
            Reply::Cid("c".into()),
            Reply::Data(vec![3]),
            Reply::Peers(vec!["a".into(), "b".into()]),
            Reply::Message {
                from: "a".into(),
                data: vec![4],
            },
        ]
    }

    #[test]
    fn every_truncated_frame_is_refused() {
        for frame in requests().iter().map(|request| request.encode(1)) {
            for end in 0..frame.len() {
                assert!(
                    Request::decode(&frame[..end]).is_err(),
                    "{frame:?} at {end}"
                );
            }
        }
        for frame in replies().iter().map(|reply| reply.encode(1)) {
            for end in 0..frame.len() {
                assert!(Reply::decode(&frame[..end]).is_err(), "{frame:?} at {end}");
            }
        }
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

    /// Fails each read with `errors` in turn, then reads from `rest`.
    struct Flaky<'a> {
        errors: Vec<io::ErrorKind>,
        rest: &'a [u8],
    }

    impl Read for Flaky<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.errors.pop() {
                Some(kind) => Err(kind.into()),
                None => self.rest.read(buf),
            }
        }
    }

    #[test]
    fn stream_errors_surface() {
        assert_eq!(
            write_frame(&mut Broken, b"x").map_err(|error| error.kind()),
            Err(io::ErrorKind::BrokenPipe)
        );
        Broken.flush().expect("flush");
        let mut stream = Vec::new();
        write_frame(&mut stream, b"ok").expect("write");
        let mut interrupted = Flaky {
            errors: vec![io::ErrorKind::Interrupted],
            rest: &stream,
        };
        assert_eq!(
            read_frame(&mut interrupted).expect("retried"),
            Some(b"ok".to_vec())
        );
        let mut failing = Flaky {
            errors: vec![io::ErrorKind::ConnectionReset],
            rest: &stream,
        };
        assert_eq!(
            read_frame(&mut failing).map_err(|error| error.kind()),
            Err(io::ErrorKind::ConnectionReset)
        );
    }

    #[test]
    fn frames_are_length_delimited_and_bounded() {
        let mut stream = Vec::new();
        write_frame(&mut stream, b"one").expect("write");
        write_frame(&mut stream, b"").expect("write");
        assert!(write_frame(&mut stream, &vec![0; MAX_FRAME + 1]).is_err());
        let mut input = stream.as_slice();
        assert_eq!(read_frame(&mut input).expect("one"), Some(b"one".to_vec()));
        assert_eq!(read_frame(&mut input).expect("empty"), Some(Vec::new()));
        assert_eq!(read_frame(&mut input).expect("end"), None);
        assert!(read_frame(&mut [0u8, 0].as_slice()).is_err());
        assert!(read_frame(&mut [0u8, 0, 0, 5, 1].as_slice()).is_err());
        let oversized = ((MAX_FRAME + 1) as u32).to_be_bytes();
        assert!(read_frame(&mut oversized.as_slice()).is_err());
    }
}
