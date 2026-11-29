// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Datagram rendezvous: RV_ACCEPT, a datagram UP_NEW and RV_REMOTE over a transport-kind datagram session (IF
//! §12.13), kernel side (W1-K11). Core routes the rendezvous; what a line or a channel carries is the plane's and
//! the transport's, never core's. Core decides here: what a dial offers ([`Lines`], and [`resolve`] for the UP_NEW
//! PAIR* the plane task reads), that a dial whose opening says nothing is never dialled, and that an answered
//! leg mirrors what was offered. The connector carries: it binds the listener, begins the datagram session and
//! implements [`DatagramCarrier`] and [`DatagramLeg`]; [`Rendezvous`] puts core's rules in front of it.

mod opening;
pub mod unit;

pub use opening::{resolve, DialOpening, Lines};

/// The name `plane_driver::port_services` still reads (until it names the datagram one: NEEDS row, ARCH-E12).
pub use self::DatagramBridge as MediaBridge;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{FROM_CLIENT, FROM_UPSTREAM, MSG_FLUSH, MSG_PACED, SK_MEDIA};

use crate::plugin_records::RecordsDenied;

/// One datagram session's leg as the connector's session task holds it (today's `Pairing` and its `Bridge`).
/// Dropping it drops the TransportSession.
pub trait DatagramLeg: Send + Sync + 'static {
    /// An accepted leg: wait until the caller's lines have settled (today's `Pairing::wait_opening`), then its
    /// media kinds in line order and its channel labels in the order the caller opened them. A closed leg =
    /// `Unavailable`.
    fn settled(&self) -> BoxFut<'_, Result<Lines, RecordsDenied>>;
    /// A dialled leg: hand the far end's answer to the transport (`event(Rendezvous(description))`) and, once
    /// it has taken it, the answered leg's media kinds and channel labels.
    fn answer<'a>(&'a self, description: &'a str) -> BoxFut<'a, Result<Lines, RecordsDenied>>;
    /// Close the session now (core refused it).
    fn close(&self);
    /// Resolves once the session has closed (the far end went away, or `close` ran): the plane session that holds the
    /// bridge is told. The default never resolves.
    fn closed(&self) -> BoxFut<'_, ()> {
        Box::pin(std::future::pending())
    }
    /// The kind the core-written head of `stream` stated (`SK_MEDIA` or `SK_CHANNEL`); `None` before its head.
    /// One lookup in the session's state. The default carries no streams.
    fn stream_kind(&self, _stream: u64) -> Option<u32> {
        None
    }
    /// The plane's EX_MSG on `stream` (`flags` = its MSG_*), handed to `TransportPort::emit` under the session's
    /// lock (`E_BODY`, with `E_PACED` for MSG_PACED toward an image that stated D_PACED; `E_FLUSH` alone for
    /// MSG_FLUSH toward one that stated D_FLUSH, no call otherwise). A stream with no head or one that ended =
    /// `Invalid`; MSG_FLUSH or MSG_PACED on a stream that is not SK_MEDIA = `Invalid`; a closed leg = `Unavailable`.
    /// A stream the transport answered `StreamFull` on holds this message until its `StreamWritable`. The default
    /// carries nothing.
    fn send<'a>(
        &'a self,
        _stream: u64,
        _flags: u32,
        _payload: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
    /// The next piece of this leg for the plane, in the order the transport said it: one core-written `P_HEAD`
    /// per stream before its first message (U64Rec stream id, STREAM_KIND, the transport's PAIR*), its messages
    /// (`P_TEXT` or `P_BINARY`, with `P_FIN`), and `P_END` when the stream ended or was reset. The bytes start
    /// with the stream id (8 bytes LE). `None` once the session has closed. Cancel safe: a piece is taken only
    /// when returned. The default has no piece: it is `None` once the session has closed ([`Self::closed`]), never
    /// before, so a leg that carries no pieces is held until it closes.
    fn next(&self) -> BoxFut<'_, Option<LegPiece>> {
        Box::pin(async move {
            self.closed().await;
            None
        })
    }
}

/// One piece of a datagram leg for the plane: its `P_*` flags and its bytes (stream id, then the head records or
/// the message), copied once from the transport's buffer into this piece.
pub struct LegPiece {
    /// The piece's P_* flags.
    pub flags: u32,
    /// The stream id (8 bytes LE), then the head records or the message.
    pub bytes: Vec<u8>,
}

/// A carrier's answer: the transport's RENDEZVOUS text and the leg it began.
pub type Carried = (Box<str>, Box<dyn DatagramLeg>);

/// The connector's datagram carriers. `accept` binds the route's datagram listener and begins
/// `ROLE_DATAGRAM, CONN_ACCEPT` with the offer; `dial` begins `ROLE_DATAGRAM, CONN_DIAL` with `ConnInfo.head` =
/// `opening`, which core has already checked. Each answers the transport's RENDEZVOUS text and the leg.
pub trait DatagramCarrier: Send + Sync + 'static {
    fn accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>>;
    fn dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>>;
}

/// Core's rendezvous over a connector's carriers: the only way a [`DatagramBridge`] is made.
/// RENDEZVOUS(RV_ACCEPT), a datagram UP_NEW and RENDEZVOUS(RV_REMOTE). Core picks the datagram listener (the
/// route's core config, CORE_CFG(ROUTE_MEDIA), §12.10), the admitted datagram transport (by the protocol word
/// the route names), and the session; it never tells the plane which transport or listener served it, nor the
/// transport which plane asked. The services hold it as `Rendezvous<dyn DatagramCarrier>`.
pub struct Rendezvous<C: ?Sized> {
    carrier: C,
}

impl<C: DatagramCarrier> Rendezvous<C> {
    pub fn new(carrier: C) -> Self {
        Rendezvous { carrier }
    }
}

impl<C: DatagramCarrier + ?Sized> Rendezvous<C> {
    /// A client's offer: bind/choose the listener, `TransportPort::begin(ROLE_DATAGRAM, CONN_ACCEPT)`,
    /// `event(Rendezvous(offer))`, return the transport's RENDEZVOUS text and a bridge that carries the datagram
    /// session's flows to the plane session as exchange `exchange` (FROM_CLIENT pieces, EX_MSG back).
    pub fn accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<(Box<str>, DatagramBridge), RecordsDenied>> {
        Box::pin(async move {
            let (answer, leg) = self.carrier.accept(route, offer).await?;
            Ok((
                answer,
                DatagramBridge {
                    leg,
                    dialled: None,
                    refused: None,
                },
            ))
        })
    }

    /// An upstream dial (round 27: with its opening): `begin(ROLE_DATAGRAM, CONN_DIAL)` with `ConnInfo.head` =
    /// `opening` (nested PAIR* records, `media` = <kind> lines then `channel` = <label> lines, ≥ 1; empty or any
    /// other name = `Invalid`, never dialled); returns the local offer and the bridge (FROM_UPSTREAM). The bridge
    /// keeps `opening` and refuses, in `remote`, an answered leg that does not mirror it.
    pub fn dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<(Box<str>, DatagramBridge), RecordsDenied>> {
        Box::pin(async move {
            // Checked before the carrier: an opening that states nothing is never dialled.
            let offered = Lines::read(opening)?;
            let (offer, leg) = self.carrier.dial(route, opening).await?;
            Ok((
                offer,
                DatagramBridge {
                    leg,
                    dialled: Some(offered),
                    refused: None,
                },
            ))
        })
    }
}

/// Owned by the plane session's task (one owner, §11.3); dropping it drops the TransportSession.
pub struct DatagramBridge {
    leg: Box<dyn DatagramLeg>,
    /// A dialled bridge's opening: the lines its answered leg must mirror. `None` = an accepted (caller) leg.
    dialled: Option<Lines>,
    /// `remote`'s refusal text once it closed the session for not mirroring the opening.
    refused: Option<Box<str>>,
}

impl DatagramBridge {
    /// Round 27. The opening that mirrors this accepted (RV_ACCEPT) caller leg, as `dial`'s `opening`: one `media`
    /// = <kind> per caller line in order, then one `channel` = <label> per caller data channel in the order the
    /// caller opened them (today's connector `Bridge::opening` + `caller_channels`, datagram.rs:2567-2577, :2601, kept).
    /// Waits until the caller's lines have settled (today's `wait_opening`, datagram.rs:2815-2842); a closed leg
    /// or one with no line and no channel = `Unavailable`. A dialled bridge answers `Invalid`.
    pub fn opening(&self) -> BoxFut<'_, Result<Box<[u8]>, RecordsDenied>> {
        Box::pin(async move {
            if self.dialled.is_some() {
                return Err(RecordsDenied::Invalid);
            }
            let caller = self.leg.settled().await?;
            if caller.is_empty() {
                return Err(RecordsDenied::Unavailable);
            }
            caller.write()
        })
    }
    /// RV_REMOTE: the far end's answer for a dialled session. Round 27: once the transport has taken the answer,
    /// the answered leg's media lines must mirror the opening's `media` lines (same count, same kind at every
    /// position; today's `Bridge::mirrored`, datagram.rs:2580-2597, kept) and carry every opening `channel`;
    /// otherwise the dialled session is closed and `remote` returns `Invalid` (the plane gets P_RV_FAILED with a
    /// REFUSAL whose text is `mirrored`'s, e.g. "line 0 is `audio` on the caller's leg and `video` upstream").
    pub fn remote<'a>(&'a mut self, description: &'a str) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            // An accepted leg has no answer to take; a refused dial is closed for good.
            let Some(offered) = self.dialled.as_ref() else {
                return Err(RecordsDenied::Invalid);
            };
            if self.refused.is_some() {
                return Err(RecordsDenied::Invalid);
            }
            let answered = self.leg.answer(description).await?;
            if let Err(text) = offered.mirrored_by(&answered) {
                self.leg.close();
                self.refused = Some(text);
                return Err(RecordsDenied::Invalid);
            }
            Ok(())
        })
    }
    /// Resolves once the datagram session has closed: what a plane session holding this bridge waits on.
    pub fn closed(&self) -> BoxFut<'_, ()> {
        self.leg.closed()
    }
    /// The text of `remote`'s refusal (the P_RV_FAILED REFUSAL text), once it closed the session.
    pub fn refusal(&self) -> Option<&str> {
        self.refused.as_deref()
    }
    /// The kind `stream`'s core-written head stated ([`DatagramLeg::stream_kind`]); `None` before its head.
    #[must_use]
    pub fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.leg.stream_kind(stream)
    }
    /// EX_MSG on this rendezvous exchange: `payload` on `stream` with the plane's MSG_* `flags`, to the leg. Core's
    /// rules first, before the carrier: an empty payload without MSG_FLUSH is no message, a stream no head
    /// announced takes nothing, and MSG_FLUSH or MSG_PACED go to a stream whose head stated SK_MEDIA only (each
    /// `Invalid`); a dial closed for not mirroring its opening is `Unavailable`.
    pub fn send<'a>(
        &'a self,
        stream: u64,
        flags: u32,
        payload: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        if let Err(denied) = self.admits(stream, flags, payload) {
            return Box::pin(std::future::ready(Err(denied)));
        }
        self.leg.send(stream, flags, payload)
    }
    /// The rules [`Self::send`] applies before the leg.
    fn admits(&self, stream: u64, flags: u32, payload: &[u8]) -> Result<(), RecordsDenied> {
        if payload.is_empty() && flags & MSG_FLUSH == 0 {
            return Err(RecordsDenied::Invalid);
        }
        if self.refused.is_some() {
            return Err(RecordsDenied::Unavailable);
        }
        let Some(kind) = self.leg.stream_kind(stream) else {
            return Err(RecordsDenied::Invalid);
        };
        if flags & (MSG_FLUSH | MSG_PACED) != 0 && kind != SK_MEDIA {
            return Err(RecordsDenied::Invalid);
        }
        Ok(())
    }
    /// The next piece of the leg for the plane and the side it comes from: FROM_CLIENT on an accepted (RV_ACCEPT)
    /// leg, FROM_UPSTREAM on a dialled one. `None` once the session has closed. Cancel safe as the leg's `next`.
    pub fn next(&self) -> BoxFut<'_, Option<(u32, LegPiece)>> {
        let from = if self.dialled.is_some() {
            FROM_UPSTREAM
        } else {
            FROM_CLIENT
        };
        Box::pin(async move { self.leg.next().await.map(|piece| (from, piece)) })
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests;
