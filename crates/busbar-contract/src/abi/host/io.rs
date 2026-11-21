// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST'S I/O TABLE, `io.*` (`BUSBAR-1.6.0.md` THE DESIGN, the connections section), as a `#[repr(C)]` table of host slots.

use crate::abi::mechanism::call::AbiStr;

pub use crate::abi::host::service::{ServiceFn, ServiceHead, ServiceOut};

/// The number of each host I/O service.
pub mod op {
    /// `io.open`.
    pub const OPEN: u32 = 0;
    /// `io.listen`.
    pub const LISTEN: u32 = 1;
    /// `io.accept`.
    pub const ACCEPT: u32 = 2;
    /// `io.read`.
    pub const READ: u32 = 3;
    /// `io.write`.
    pub const WRITE: u32 = 4;
    /// `io.ready`.
    pub const READY: u32 = 5;
    /// `io.shut`.
    pub const SHUT: u32 = 6;
    /// `io.close`.
    pub const CLOSE: u32 = 7;
    /// `io.spawn`.
    pub const SPAWN: u32 = 8;
    /// `io.ends`.
    pub const ENDS: u32 = 9;
}

/// The most bytes an address the host writes may take: the caller lends at least this many.
pub const MAX_ADDR: usize = 256;

/// Whether a slot may answer PENDING, and so is callable only inside a ticketed op. `false` for an op that always answers at once.
#[must_use]
pub const fn may_pend(slot: u32) -> bool {
    matches!(slot, op::ACCEPT | op::READ | op::WRITE | op::READY)
}

/// `io.listen`'s `in`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ListenIn {
    /// The head.
    pub head: ServiceHead,
    /// The address to bind, `ip:port`.
    pub bind: AbiStr,
    /// The caller's buffer for the address bound.
    pub addr_buf: *mut u8,
    /// Its capacity: at least [`MAX_ADDR`].
    pub addr_cap: usize,
}

/// `io.read`'s `in`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ReadIn {
    /// The head.
    pub head: ServiceHead,
    /// The handle.
    pub handle: u64,
    /// The caller's buffer.
    pub buf: *mut u8,
    /// Its capacity.
    pub cap: usize,
}

/// `io.write`'s `in`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WriteIn {
    /// The head.
    pub head: ServiceHead,
    /// The handle.
    pub handle: u64,
    /// The bytes.
    pub bytes: *const u8,
    /// How many.
    pub len: usize,
}
