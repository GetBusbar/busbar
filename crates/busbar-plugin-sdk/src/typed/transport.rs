// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRANSPORT KIND, typed: a framer. Core owns listeners, sockets, child pipes, TLS, DTLS, ALPN, accept and dial;
//! a transport turns a connection's bytes (or a datagram session's datagrams) into streams and streams into bytes.
//! Per-connection state is `Session`. Every input is a borrowed view; every output goes through the [`Wire`] sink.

use super::{Ctx, Fail, Plugin};

/// The views a transport reads, the sinks it writes and the words its describe states (the adapter's types).
pub use super::transport_adapter::{
    Backlog, Conn, Declare, Emit, Event, Field, Fields, Head, HeadBuf, HeadOut, HeadWrite,
    Malformed, Methods, Name, Parts, Role, Sides, Sink, Value, Wire, close, end, msg, path, piece,
    scheme,
};

/// A framer.
pub trait Transport: Plugin {
    /// One connection's (or datagram session's) state.
    type Session: Send + 'static;

    /// The whole describe answer, in the order this transport states it: its methods, sides, schema, errors and
    /// protocol words (`Declare`).
    fn declare(d: &mut Declare<'_, '_>);

    /// A new connection or datagram session. Answer: SESSION first, then what the far end is owed.
    fn begin(
        &self,
        cx: Ctx<'_>,
        conn: &Conn<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<Self::Session, Fail>;

    /// Bytes read from the connection (empty = EOF). The answer states exactly one `taken`.
    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Self::Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, s, rx, out);
        Err(Fail::unsupported())
    }

    /// Core sends pieces on a stream. `e.parts()` borrows each piece's bytes in place: no gather copy.
    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Self::Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, s, e, out);
        Err(Fail::unsupported())
    }

    /// The `wake_at` time passed. The answer states `taken(0)`.
    fn timer(
        &self,
        cx: Ctx<'_>,
        s: &mut Self::Session,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, s, out);
        Err(Fail::unsupported())
    }

    /// One datagram on `path` (`flags`: `path::SECURED` when core's DTLS opened it).
    fn datagram(
        &self,
        cx: Ctx<'_>,
        s: &mut Self::Session,
        path: u32,
        flags: u32,
        dg: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, s, path, flags, dg, out);
        Err(Fail::unsupported())
    }

    /// A core-side datagram event (a path, keying material, the far end's rendezvous text), decoded.
    fn event(
        &self,
        cx: Ctx<'_>,
        s: &mut Self::Session,
        ev: Result<Event<'_>, Fail>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        let _ = (cx, s, ev, out);
        Err(Fail::unsupported())
    }

    /// Cold: the ALPN ids (`Sink::alpn`) and, for `Role::Client`, the default head lines (`Sink::line`) of a side.
    fn offer(&self, cx: Ctx<'_>, role: Role, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        let _ = (cx, role, out);
        Err(Fail::unsupported())
    }
}
