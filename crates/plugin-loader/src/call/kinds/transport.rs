// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport 2.0: `begin` opens a session; `ingest`, `emit`, `timer`, `datagram` and `event` run on it;
//! `offer` is plain. Every call is the sdk's (`transport::pack`, `transport::slot`).
//!
//! `emit` is the one output call: a set of pieces in the fixed order HEAD, BODY, TRAILERS, END with one
//! blob per piece that carries bytes, so a small answer is one crossing; `CONSUMED` (credit) and `CLOSE`
//! carry no blob.

use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::out_bufs::HostOut;
use busbar_plugin_sdk::transport::{pack, slot, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Slice};

use crate::call::{self, Mono};

pub const BEGIN: u8 = slot::begin as u8;
pub const INGEST: u8 = slot::ingest as u8;
pub const EMIT: u8 = slot::emit as u8;
pub const TIMER: u8 = slot::timer as u8;
pub const DATAGRAM: u8 = slot::datagram as u8;
pub const EVENT: u8 = slot::event as u8;
pub const OFFER: u8 = slot::offer as u8;

/// The byte-carrying pieces of one `emit`, in the contract's fixed order (defined beside the ports).
pub use busbar_ports::transport::EmitParts as Pieces;

/// The present pieces packed to the front, and how many there are.
fn packed<'a>(parts: Pieces<'a>) -> ([Bytes<'a>; 4], usize) {
    let mut out: [Bytes<'a>; 4] = [Bytes::EMPTY; 4];
    let mut n = 0;
    // E_REFUSE is sent alone, so at most four entries are ever present.
    for piece in [
        parts.head,
        parts.body,
        parts.trailers,
        parts.end,
        parts.refuse,
    ]
    .into_iter()
    .flatten()
    {
        out[n] = Bytes::new(piece);
        n += 1;
    }
    (out, n)
}

super::proxy!(Transport);

/// One live transport session (a connection) and its output state (defined beside the ports).
pub use busbar_ports::transport::TransportSession as SessionHandle;

impl Proxy {
    /// Opens the connection's session. texts: alpn, sni, peer, local, local_fingerprint. blobs:
    /// tls_peer_cert, leftover, head.
    pub fn begin<'o>(
        &self,
        buf: &'o mut HostOut,
        conn: &ConnInfo<'_>,
    ) -> Result<(Option<SessionHandle>, Answer<'o>), CallError> {
        let (s, answer) = pack::begin(conn.mono_ns, conn, |call| {
            call::opens(&self.to, BEGIN, call, &[], buf)
        })?;
        Ok((
            s.map(|s| SessionHandle {
                s,
                wire: busbar_plugin_sdk::wire::Wire::new(),
            }),
            answer,
        ))
    }

    pub fn offer<'o>(
        &self,
        buf: &'o mut HostOut,
        at: Mono,
        role: u32,
    ) -> Result<Answer<'o>, CallError> {
        pack::offer(at.0, role, |call| {
            call::plain(&self.to, OFFER, call, &[], buf)
        })
    }
}

// The calls on a live transport session. Free functions: the session type is the ports crate's, so
// this crate cannot add methods to it.

pub fn ingest<'o>(
    session: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    bytes: &[u8],
) -> Result<Answer<'o>, CallError> {
    pack::ingest(at.0, Bytes::new(bytes), |call| {
        call::on(&mut session.s, INGEST, call, &[], buf)
    })
}

/// One output call. `pieces` is the contract's piece set (its bits name which of `parts` are
/// present, and CONSUMED or CLOSE); `credit` is the bytes of credit given with CONSUMED, else 0.
#[allow(clippy::too_many_arguments)]
pub fn emit<'o>(
    session: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    stream: u64,
    pieces: u32,
    arg: u32,
    credit: u64,
    parts: Pieces<'_>,
) -> Result<Answer<'o>, CallError> {
    let (blobs, n) = packed(parts);
    let lent = blobs.get(..n).unwrap_or_default();
    pack::emit(
        at.0,
        stream,
        pieces,
        arg,
        credit,
        Slice::new(lent),
        |call| call::on(&mut session.s, EMIT, call, &[], buf),
    )
}

pub fn timer<'o>(
    session: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
) -> Result<Answer<'o>, CallError> {
    pack::timer(at.0, |call| call::on(&mut session.s, TIMER, call, &[], buf))
}

/// `blobs[0]` = `bytes`.
pub fn datagram<'o>(
    session: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    path: u32,
    flags: u32,
    bytes: &[u8],
) -> Result<Answer<'o>, CallError> {
    pack::datagram(at.0, path, flags, Bytes::new(bytes), |call| {
        call::on(&mut session.s, DATAGRAM, call, &[], buf)
    })
}

/// `blobs[0]` = `arg`.
pub fn event<'o>(
    session: &mut SessionHandle,
    buf: &'o mut HostOut,
    at: Mono,
    ev: u32,
    arg: &[u8],
) -> Result<Answer<'o>, CallError> {
    pack::event(at.0, ev, Bytes::new(arg), |call| {
        call::on(&mut session.s, EVENT, call, &[], buf)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_pack_to_the_front_in_the_fixed_order() {
        let parts = Pieces {
            head: Some(b"h"),
            body: None,
            trailers: Some(b"t"),
            end: Some(b""),
            refuse: None,
        };
        let (blobs, n) = packed(parts);
        assert_eq!(n, 3);
        assert_eq!(blobs[0].get(), b"h");
        assert_eq!(blobs[1].get(), b"t");
        assert!(blobs[2].get().is_empty());
    }

    #[test]
    fn a_credit_only_emit_carries_no_blob() {
        assert_eq!(packed(Pieces::default()).1, 0);
    }

    /// The heads `emit` and the one-number methods cross with are the sdk packer's, at the sizes the method
    /// table states (converted from the hand head records' sizes: the heads are the sdk's now).
    #[test]
    fn the_heads_are_the_sizes_the_method_table_states() {
        type Pack<'p> = dyn Fn(&mut dyn FnMut(&call::Call<'_>)) + 'p;
        let head = |pack: &Pack<'_>| {
            let mut len = None;
            pack(&mut |call| len = Some(call.head().len()));
            len.expect("the packer crossed")
        };
        let conn = ConnInfo {
            role: 0,
            flags: 0,
            alpn: busbar_plugin_sdk::types::Str::EMPTY,
            sni: busbar_plugin_sdk::types::Str::EMPTY,
            peer: busbar_plugin_sdk::types::Str::EMPTY,
            local: busbar_plugin_sdk::types::Str::EMPTY,
            tls_peer_cert: Bytes::EMPTY,
            leftover: Bytes::EMPTY,
            head: Bytes::EMPTY,
            local_fingerprint: busbar_plugin_sdk::types::Str::EMPTY,
            mono_ns: 0,
        };
        assert_eq!(head(&|f| pack::begin(0, &conn, |c| f(c))), 16);
        assert_eq!(
            head(&|f| pack::emit(0, 1, 0, 0, 0, Slice::new(&[]), |c| f(c))),
            24
        );
        assert_eq!(
            head(&|f| pack::datagram(0, 1, 0, Bytes::EMPTY, |c| f(c))),
            8
        );
        assert_eq!(head(&|f| pack::event(0, 1, Bytes::EMPTY, |c| f(c))), 4);
        assert_eq!(head(&|f| pack::offer(0, 1, |c| f(c))), 4);
    }
}
