// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CONN host I/O through [`super::Ctx::need`]: the host dials, wraps TLS and moves bytes; the plugin speaks its
//! protocol over the connection it is handed and never opens a socket. Each request is one `need`.

pub use crate::need::api::{Conn, Opened, Tls};

use super::SecureVec;

/// Dial `dest` (a host:port the instance's `check` stated) with `tls`, under egress class `egress`.
pub struct Open<'a> {
    pub dest: &'a str,
    pub tls: Tls<'a>,
    pub egress: u32,
}

/// Dial the first of `dest` that answers (a seed list), as [`Open`].
pub struct OpenParts<'a> {
    pub dest: &'a [&'a str],
    pub tls: Tls<'a>,
    pub egress: u32,
}

/// Upgrade `conn` to TLS in band (a protocol's STARTTLS).
pub struct StartTls<'a> {
    pub conn: &'a Conn,
    pub tls: Tls<'a>,
}

/// Write all of `bytes` to `conn`.
pub struct Write<'a> {
    pub conn: &'a Conn,
    pub bytes: &'a [u8],
}

/// Read up to `max` bytes from `conn` into a fresh wiped buffer.
pub struct Read<'a> {
    pub conn: &'a Conn,
    pub max: u32,
}

/// Read up to `max` bytes from `conn`, appended to `buf` (no new buffer); answers whether the peer closed.
pub struct ReadInto<'a> {
    pub conn: &'a Conn,
    pub max: u32,
    pub buf: &'a mut SecureVec,
}

/// Close `conn`; `reusable` hands it back to the host for reuse.
pub struct Close {
    pub conn: Conn,
    pub reusable: bool,
}
