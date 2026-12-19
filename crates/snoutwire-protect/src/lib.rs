// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: 2026 Snoutwire contributors
#![forbid(unsafe_code)]

pub mod error;
pub mod parallel;
pub mod qcldpc;
pub mod qcldpc_func;

pub use error::ProtectError;
pub use parallel::{PARALLEL_FROM, Workers};
pub use qcldpc::Qcldpc;
pub use qcldpc_func::{QcldpcCheck, QcldpcProtect, QcldpcUnprotect};
