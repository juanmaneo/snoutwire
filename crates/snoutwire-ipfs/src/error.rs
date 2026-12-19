// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IpfsError {
    #[error("the IPFS worker is not running")]
    Closed,
    #[error("the IPFS worker did not answer within {0} seconds")]
    Timeout(u64),
    #[error("cannot reach the IPFS worker: {0}")]
    Io(#[source] std::io::Error),
    #[error("IPFS refused: {0}")]
    Refused(String),
    #[error("IPFS answer is malformed: {0}")]
    Malformed(String),
    #[error("IPFS content is larger than {limit} bytes")]
    TooLarge { limit: usize },
}
