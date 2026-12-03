// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EGRESS WALK'S CONNECTION TABLE, as the kernel holds it: one concrete value carrying, as
//! plain closures, exactly the connection calls the walk (`far_end.rs`) makes and nothing else.
//! The kernel cannot name the process's connector (the connector's crate is built on the
//! kernel), so the composition root fills this value from the one connector it owns and hands it
//! in on [`super::Egress::conns`]; a test fills it from its own scripted table. The arrow from the
//! kernel to the connector is the closures, not a trait.
//!
//! Each call answers exactly as the connector's own call of that name answers; the closures are
//! built once, when the root composes the walk, and are only called on the request path.

use std::sync::Arc;
use std::task::{Context, Poll};

use busbar_contract::conn::{
    ConnCause, ConnError, ConnId, HeadDefaults, InstanceId, LocatedTarget, NeedId, OpenDesc,
    OwnedHead, Piece,
};

/// The framer's defaults for one attempt and the locate answer behind them, if the table carries
/// one: `(owner, need, target, timeout_ms, carrier)`; `timeout_ms` is the attempt's remaining budget, zero
/// = no deadline.
pub type LocateHeadFn = Box<
    dyn Fn(
            InstanceId,
            NeedId,
            &str,
            u64,
            u32,
        ) -> Result<(HeadDefaults, Option<Arc<LocatedTarget>>), ConnError>
        + Send
        + Sync,
>;

/// Open a connection for `need`, the opener's built head given over whole: `(caller, (need, carrier), desc,
/// head, require_secure, located)`.
pub type OpenOwnedFn = Box<
    dyn Fn(
            InstanceId,
            (NeedId, u32),
            &OpenDesc<'_>,
            OwnedHead,
            bool,
            Option<&Arc<LocatedTarget>>,
        ) -> Result<ConnId, ConnError>
        + Send
        + Sync,
>;

/// Offer bytes to a connection: `(caller, conn, bytes, end, text)`.
pub type WriteFn =
    Box<dyn Fn(InstanceId, ConnId, &[u8], bool, bool) -> Result<usize, ConnError> + Send + Sync>;

/// Offer a complete empty message without closing the write side.
pub type EmptyMessageFn =
    Box<dyn Fn(InstanceId, ConnId, bool) -> Result<usize, ConnError> + Send + Sync>;

/// The next piece of a connection, its bytes into the buffer, waking the context's waker when
/// nothing is ready. Oversized field blocks move into the separate fields buffer.
pub type PollReadFieldsFn = Box<
    dyn Fn(
            InstanceId,
            ConnId,
            &mut Context<'_>,
            &mut [u8],
            &mut busbar_contract::secure::SecureVec,
        ) -> Poll<Result<Piece, ConnError>>
        + Send
        + Sync,
>;

/// One fact the table keeps of a connection: `(caller, conn)`.
pub type ConnFactFn<T> = Box<dyn Fn(InstanceId, ConnId) -> T + Send + Sync>;

/// The connection calls of the egress walk. Every field is the connector's call of that name; the
/// methods of the same names call them.
pub struct EgressConns {
    /// The connector's `locate_head_on`.
    pub locate_head: LocateHeadFn,
    /// The connector's `open_owned_on`.
    pub open_owned: OpenOwnedFn,
    /// The connector's `write`.
    pub write: WriteFn,
    pub write_empty_message: EmptyMessageFn,
    /// The connector's `poll_read_fields`.
    pub poll_read_fields: PollReadFieldsFn,
    /// Why a failed connection failed (the connector's `failure_cause`): the host's own outbound
    /// framer fault is told from a far end that failed by it. `None` reads as the far end's.
    pub failure_cause: ConnFactFn<Option<ConnCause>>,
    /// Every wire attempt sent zero bytes and the last attempt is terminal.
    pub failed_before_send: ConnFactFn<bool>,
    /// The kind of the message the body piece last read belongs to (the connector's
    /// `message_text`): `Some(true)` text, `Some(false)` binary, `None` not stated.
    pub message_text: ConnFactFn<Option<bool>>,
    /// The code the far end's side ended with (the connector's `close_code`), unjudged.
    pub close_code: ConnFactFn<Option<u32>>,
    /// Close the connection (the connector's `close`).
    pub close: ConnFactFn<Result<(), ConnError>>,
}

impl EgressConns {
    pub fn locate_head(
        &self,
        owner: InstanceId,
        need: NeedId,
        target: &str,
        timeout_ms: u64,
        carrier: u32,
    ) -> Result<(HeadDefaults, Option<Arc<LocatedTarget>>), ConnError> {
        (self.locate_head)(owner, need, target, timeout_ms, carrier)
    }

    pub fn open_owned(
        &self,
        caller: InstanceId,
        ride: (NeedId, u32),
        desc: &OpenDesc<'_>,
        head: OwnedHead,
        require_secure: bool,
        located: Option<&Arc<LocatedTarget>>,
    ) -> Result<ConnId, ConnError> {
        (self.open_owned)(caller, ride, desc, head, require_secure, located)
    }

    pub fn write(
        &self,
        caller: InstanceId,
        conn: ConnId,
        bytes: &[u8],
        end: bool,
        text: bool,
    ) -> Result<usize, ConnError> {
        (self.write)(caller, conn, bytes, end, text)
    }

    pub fn write_empty_message(
        &self,
        caller: InstanceId,
        conn: ConnId,
        text: bool,
    ) -> Result<usize, ConnError> {
        (self.write_empty_message)(caller, conn, text)
    }

    pub fn poll_read_fields(
        &self,
        caller: InstanceId,
        conn: ConnId,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        fields: &mut busbar_contract::secure::SecureVec,
    ) -> Poll<Result<Piece, ConnError>> {
        (self.poll_read_fields)(caller, conn, cx, buf, fields)
    }

    #[must_use]
    pub fn failure_cause(&self, caller: InstanceId, conn: ConnId) -> Option<ConnCause> {
        (self.failure_cause)(caller, conn)
    }

    #[must_use]
    pub fn message_text(&self, caller: InstanceId, conn: ConnId) -> Option<bool> {
        (self.message_text)(caller, conn)
    }

    #[must_use]
    pub fn close_code(&self, caller: InstanceId, conn: ConnId) -> Option<u32> {
        (self.close_code)(caller, conn)
    }

    pub fn close(&self, caller: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        (self.close)(caller, conn)
    }
}
