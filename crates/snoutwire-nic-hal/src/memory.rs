// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use crate::DatagramEndpoint;
use crossbeam_queue::ArrayQueue;
use std::{io, iter, sync::Arc};

const MAX_DATAGRAM_SIZE: usize = 65535;

/// Test-side view of a port: injects what the port receives and drains what it
/// sends. Clones share the same queues, so another thread may drive it.
#[derive(Clone, Debug)]
pub struct MemoryHandle {
    inbound: Arc<ArrayQueue<Vec<u8>>>,
    outbound: Arc<ArrayQueue<Vec<u8>>>,
}

impl MemoryHandle {
    /// Queues a datagram for the port to receive. Fails with `WouldBlock` when full.
    pub fn inject(&self, bytes: impl AsRef<[u8]>) -> io::Result<()> {
        push(&self.inbound, bytes.as_ref())
    }

    #[must_use]
    pub fn drain(&self) -> Vec<Vec<u8>> {
        iter::from_fn(|| self.outbound.pop()).collect()
    }

    #[must_use]
    pub fn rx_pending(&self) -> usize {
        self.inbound.len()
    }
}

/// One end of a bounded in-memory link.
#[derive(Debug)]
pub struct MemoryPort {
    link: MemoryHandle,
}

impl MemoryPort {
    /// Two connected ports, each queue holding `capacity` datagrams (at least one).
    #[must_use]
    pub fn pair(capacity: usize) -> (Self, Self) {
        let a = Arc::new(ArrayQueue::new(capacity.max(1)));
        let b = Arc::new(ArrayQueue::new(capacity.max(1)));
        (
            Self {
                link: MemoryHandle {
                    inbound: a.clone(),
                    outbound: b.clone(),
                },
            },
            Self {
                link: MemoryHandle {
                    inbound: b,
                    outbound: a,
                },
            },
        )
    }

    #[must_use]
    pub fn handle(&self) -> MemoryHandle {
        self.link.clone()
    }
}

fn push(queue: &ArrayQueue<Vec<u8>>, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_DATAGRAM_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "datagram exceeds 65535 bytes",
        ));
    }
    queue
        .push(bytes.to_vec())
        .map_err(|_| io::ErrorKind::WouldBlock.into())
}

impl DatagramEndpoint for MemoryPort {
    fn receive(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let packet = self.link.inbound.pop().ok_or(io::ErrorKind::WouldBlock)?;
        if packet.len() > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receive buffer too small",
            ));
        }
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        push(&self.link.outbound, bytes)
    }
}
