// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared upstream channels, `demux` and the tick over the plane port (IF §8.6, §12.19, §12.23; PLANE-DRIVER.md
//! slice 7).
//!
//! * CHANNEL and CH_READY intents are resolved by [`Resolver`](super::port_intents::Resolver) against a
//!   [`ChannelHost`]: an attached channel is delivered as `piece(FROM_CORE, exchange, P_CHANNEL, CH_ATTACH)` and
//!   held by the session's [`Task`] under its exchange (dropping the task detaches it); an attach that fails is
//!   `P_ERROR` with one REFUSAL on that exchange. [`UpstreamHost`] is the production host over
//!   [`UpstreamChannels`]; its calls are awaited on the session's task. A held channel is a trait object the
//!   session keeps by exchange, so its calls box their futures (CHANNEL routes only, never a plain request).
//! * [`demux`] is the sessionless `PlanePort::demux`: where one inbound channel message goes.
//! * [`read_tick`] reads the `ADMIN_TICK` answer: PUSH and EMIT records only.
//!
//! The carrier driver that spawns the child, frames the stream and builds the generations is
//! [`crate::channels::carrier`]; the session loop that delivers what the channels receive is [`super::port_carrier`].
//! This file is the plane-facing half of both ([`PortDemuxer`] is the plane's `demux` for the carrier).

use foldhash::HashMap;
use std::sync::Arc;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::MSG_ASK;
use busbar_plugin_sdk::records::{RecErr, Records};
use busbar_ports::plane::{PlaneOut, PlanePort};
use busbar_ports::PortError;

use super::port_intents::Namespace;
use super::port_session::{Calls, Task};
use crate::channels::carrier::Demuxer;
use crate::channels::{Attachment, ChannelMsg, ChannelReq, UpstreamChannels};
use crate::plugin_records::RecordsDenied;
use crate::upstreams::UpstreamDef;

/// One channel a session holds. Dropping it detaches it (and hands a pending greet to the next waiter).
pub trait Held: Send {
    fn read_only(&self) -> bool {
        false
    }
    /// EX_MSG on the channel's exchange; `ask` = the message carried MSG_ASK (it enters the ask line).
    fn send<'a>(
        &'a mut self,
        message: &'a [u8],
        ask: bool,
    ) -> BoxFut<'a, Result<(), RecordsDenied>>;
    /// EX_MSG on the held exchange with its `stream` and MSG_* `flags` as the plane wrote them. A channel has no
    /// streams and reads MSG_ASK only: the default is [`Held::send`]. A rendezvous carries the stream and every
    /// flag on to its leg.
    fn carry<'a>(
        &'a mut self,
        message: &'a [u8],
        _stream: u64,
        flags: u32,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.send(message, flags & MSG_ASK != 0)
    }
    /// CH_READY: `tail` is handed to later attachers (only the greeting session's takes effect).
    fn ready(&mut self, tail: &[u8]) -> Result<(), RecordsDenied>;
    /// This holds a rendezvous exchange (a media session), whose media streams alone take MSG_FLUSH and
    /// MSG_PACED. A channel does not.
    fn rendezvous(&self) -> bool {
        false
    }
    /// The kind (`SK_MEDIA` or `SK_CHANNEL`) the core-written head of `stream` stated on a held rendezvous; `None`
    /// before its head, and always for a channel.
    fn stream_kind(&self, _stream: u64) -> Option<u32> {
        None
    }
    /// RV_REMOTE: the far end's answer for a dialled media session (§12.13). Only a media bridge takes one; the
    /// default refuses.
    fn remote<'a>(&'a mut self, _description: &'a str) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    /// Why the last `remote` was refused, in core's words (a mirror failure names the lines), if it says.
    fn refusal(&self) -> Option<&str> {
        None
    }
    /// A datagram leg's `mirror` (§12.13, round 27): the opening that mirrors this accepted (RV_ACCEPT) media
    /// bridge's caller leg, once its lines have settled. Only an accepted media bridge has one; the default
    /// refuses (`Invalid`).
    fn opening(&mut self) -> BoxFut<'_, Result<Box<[u8]>, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    /// The next message from the far end, or the end of what this holds (`ChannelMsg::Ended`: a channel's generation
    /// ended, a media session closed). The default never resolves: a holder with nothing to say keeps its session
    /// alive and says nothing. Cancel safe: a dropped future loses nothing.
    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        Box::pin(std::future::pending())
    }
    /// When the media session this holds opened; `None` = it holds none (a channel). A held media session makes
    /// its session's unit a media unit (`crate::media::unit`): bounded by its plane's ceiling, live for its money,
    /// and audited at its end.
    fn media_opened(&self) -> Option<std::time::Instant> {
        None
    }
    /// Core ends what this holds now, before letting it go: a media bridge closes its leg. The default does
    /// nothing beyond the drop that follows.
    fn close_now(&mut self) {}
}

/// The channels of one session, by exchange.
pub type Channels = HashMap<u32, Box<dyn Held>>;

/// What a CHANNEL intent asks for (§8.6 ChanRec), as the host sees it.
pub struct ChannelAttach<'a> {
    pub exchange: u32,
    pub carrier: u32,
    pub flags: u32,
    pub framing: u32,
    pub key: &'a str,
    /// The request's verified subject scope, for `CH_PER_CALLER`.
    pub subject: Option<[u8; 32]>,
    /// The request's verified ID_SUBJECT text (never the anonymous one), for a per-caller held request's grant.
    pub principal: Option<&'a str>,
    /// The nested H_METHOD, H_PATH, PAIR* of a held-request channel (`core_carrier::HTTP`); empty otherwise.
    pub head: &'a [u8],
}

/// An attachment: the numbers `CH_ATTACH` carries, and the channel itself.
pub struct Attached {
    pub generation: u64,
    pub slot: u64,
    pub greet: bool,
    pub ready_tail: bytes::Bytes,
    pub held: Box<dyn Held>,
}

/// Attaches CHANNEL intents. `Sync`: the session's resolver borrows it across awaits.
pub trait ChannelHost: Sync {
    /// Starts a hold without waiting on its network open. The pump polls the returned holder.
    fn hold(&self, _attach: &ChannelAttach<'_>) -> Result<Box<dyn Held>, RecordsDenied> {
        Err(RecordsDenied::Unavailable)
    }
    fn attach<'a>(
        &'a self,
        attach: &'a ChannelAttach<'a>,
    ) -> BoxFut<'a, Result<Attached, RecordsDenied>>;
}

impl<K: Calls + ?Sized> Task<'_, K> {
    /// Writes `message` to the channel held on `exchange`. `Ok(false)` = no channel is held there.
    pub async fn send_channel(
        &mut self,
        exchange: u32,
        message: &[u8],
        ask: bool,
    ) -> Result<bool, RecordsDenied> {
        match self.held.get_mut(&exchange) {
            Some(channel) => channel.send(message, ask).await.map(|()| true),
            None => Ok(false),
        }
    }

    /// Carries an EX_MSG (`message` on `stream` with its MSG_* `flags`) to what `exchange` holds: a channel or a
    /// rendezvous ([`Held::carry`]). `Ok(false)` = nothing is held there.
    pub async fn carry_channel(
        &mut self,
        exchange: u32,
        message: &[u8],
        stream: u64,
        flags: u32,
    ) -> Result<bool, RecordsDenied> {
        match self.held.get_mut(&exchange) {
            Some(held) => held.carry(message, stream, flags).await.map(|()| true),
            None => Ok(false),
        }
    }
}

/// The attachment [`UpstreamHost`] hands a session.
struct Link {
    attachment: Attachment,
}

impl Held for Link {
    fn read_only(&self) -> bool {
        self.attachment.slot == 0
    }
    fn send<'a>(
        &'a mut self,
        message: &'a [u8],
        ask: bool,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(self.attachment.send(message, ask))
    }

    fn ready(&mut self, tail: &[u8]) -> Result<(), RecordsDenied> {
        self.attachment.ready(tail)
    }

    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        self.attachment.recv()
    }
}

/// The plane's `demux` as the carrier's [`Demuxer`]: a refused, failed or faulted call is logged and the message has
/// no slot (the port already handled the image).
pub struct PortDemuxer(Arc<dyn PlanePort>);

impl PortDemuxer {
    #[must_use]
    pub fn new(port: Arc<dyn PlanePort>) -> Self {
        Self(port)
    }
}

impl Demuxer for PortDemuxer {
    fn demux(
        &self,
        key: &str,
        message: &[u8],
        tail: &mut Vec<u8>,
    ) -> Result<Option<Demuxed>, PortError> {
        demux(&*self.0, key, message, tail)
    }
}

/// The production [`ChannelHost`]: [`UpstreamChannels`] under the plane instance's binding. `upstream_of` names
/// the configured upstream an exchange was sent to (the walk's choice); an exchange it does not know cannot attach.
#[derive(Clone)]
pub struct UpstreamHost {
    pending: Option<Arc<super::port_admission::Pending>>,
    budget: Option<crate::channels::budget::UnitBudget>,
    channels: Arc<dyn UpstreamChannels>,
    who: Namespace,
    upstream_of: Arc<dyn Fn(u32) -> Option<Arc<UpstreamDef>> + Send + Sync>,
}

impl UpstreamHost {
    #[must_use]
    pub fn new(
        channels: Arc<dyn UpstreamChannels>,
        who: Namespace,
        upstream_of: Box<dyn Fn(u32) -> Option<Arc<UpstreamDef>> + Send + Sync>,
    ) -> Self {
        Self {
            pending: None,
            budget: None,
            channels,
            who,
            upstream_of: Arc::from(upstream_of),
        }
    }
    pub fn with_budget(mut self, budget: Option<crate::channels::budget::UnitBudget>) -> Self {
        self.budget = budget;
        self
    }
    pub fn with_admission(mut self, pending: Option<Arc<super::port_admission::Pending>>) -> Self {
        self.pending = pending;
        self
    }

    pub(crate) fn command(
        &self,
    ) -> Result<Option<crate::channels::authority::ChannelAuthority>, RecordsDenied> {
        let Some(admitted) = self.pending.as_ref().and_then(|pending| pending.admitted()) else {
            return Ok(None);
        };
        if admitted.request.registered_command().is_none() {
            return Ok(None);
        }
        crate::channels::authority::ChannelAuthority::new(admitted.request.clone()).map(Some)
    }
}

impl ChannelHost for UpstreamHost {
    fn hold(&self, attach: &ChannelAttach<'_>) -> Result<Box<dyn Held>, RecordsDenied> {
        let host = self.clone();
        let (exchange, carrier, flags, framing, subject) = (
            attach.exchange,
            attach.carrier,
            attach.flags,
            attach.framing,
            attach.subject,
        );
        // The hold outlives the answer that stated it: its key, tail and principal are copied once, when it is
        // stated (at most 64 holds a session, each key at most 128 bytes, each tail at most the 64 KiB body plus its
        // head).
        let key = bytes::Bytes::copy_from_slice(attach.key.as_bytes());
        let head = bytes::Bytes::copy_from_slice(attach.head);
        let principal = attach
            .principal
            .map(|principal| bytes::Bytes::copy_from_slice(principal.as_bytes()));
        let opening = Box::pin(async move {
            let key = std::str::from_utf8(&key).map_err(|_| RecordsDenied::Invalid)?;
            let principal = match &principal {
                Some(principal) => {
                    Some(std::str::from_utf8(principal).map_err(|_| RecordsDenied::Invalid)?)
                }
                None => None,
            };
            let attach = ChannelAttach {
                principal,
                exchange,
                carrier,
                flags,
                framing,
                subject,
                key,
                head: &head,
            };
            match tokio::time::timeout(std::time::Duration::from_secs(30), host.attached(&attach))
                .await
            {
                Ok(result) => result,
                Err(_) => Err(RecordsDenied::Unavailable),
            }
        });
        Ok(Box::new(PendingHold {
            opening: Some(opening),
            live: None,
        }))
    }

    fn attach<'a>(
        &'a self,
        attach: &'a ChannelAttach<'a>,
    ) -> BoxFut<'a, Result<Attached, RecordsDenied>> {
        Box::pin(self.attached(attach))
    }
}

impl UpstreamHost {
    async fn attached(&self, attach: &ChannelAttach<'_>) -> Result<Attached, RecordsDenied> {
        let command = self.command()?;
        let named = busbar_plugin_sdk::host_side::codec::plane::walk::hold_upstream(Records::new(
            attach.head,
        ));
        let upstream = if let Some(name) = named {
            if attach.flags & busbar_plugin_sdk::plane::CH_WATCH == 0 {
                return Err(RecordsDenied::Invalid);
            }
            self.pending
                .as_ref()
                .and_then(|pending| pending.hold_member(name))
        } else if command.is_some() {
            self.pending
                .as_ref()
                .and_then(|pending| pending.admitted())
                .and_then(|admitted| admitted.request.registered_command())
                .cloned()
        } else {
            (self.upstream_of)(attach.exchange)
        }
        .ok_or(RecordsDenied::Invalid)?;
        let who = self.who.caller();
        let req = ChannelReq {
            command: command.as_ref(),
            budget: self.budget.as_ref().ok_or(RecordsDenied::Invalid)?,
            exchange: attach.exchange,
            carrier: attach.carrier,
            flags: attach.flags,
            framing: attach.framing,
            key: attach.key,
            subject: attach.subject,
            principal: attach.principal,
            head: Records::new(attach.head),
        };
        let attachment = self.channels.attach(&who, &upstream, req).await?;
        Ok(Attached {
            generation: attachment.generation,
            slot: attachment.slot,
            greet: attachment.greet,
            ready_tail: attachment.ready_tail.clone(),
            held: Box::new(Link { attachment }),
        })
    }
}

/// Where one inbound channel message goes (§8.6 DemuxRec): `slot` ≠ 0 to that attachment, else by `flags`
/// (DX_OUTSTANDING with the tail as its fallback, DX_BROADCAST with the tail as the key, DX_FINAL, DX_RESIGHT).
/// The tail is written into the caller's buffer ([`demux`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Demuxed {
    pub slot: u64,
    pub flags: u32,
}

/// `PlanePort::demux`: the plane's answer for one framed inbound `message` on channel `key`. `None` = the plane
/// wrote no DEMUX, which is slot 0 (dropped and audited at debug). The adapter has already refused every
/// combination §8.6 forbids.
///
/// # Errors
/// The plane refused, failed or faulted; the port handled the image.
pub fn demux(
    port: &dyn PlanePort,
    key: &str,
    message: &[u8],
    tail: &mut Vec<u8>,
) -> Result<Option<Demuxed>, PortError> {
    let mut found = None;
    tail.clear();
    port.demux(key, message, &mut |out| {
        if let PlaneOut::Demux {
            slot,
            flags,
            tail: lent,
        } = out
        {
            tail.clear();
            tail.extend_from_slice(lent);
            found = Some(Demuxed { slot, flags });
        }
    })?;
    Ok(found)
}

/// What an `ADMIN_TICK` answer asks core to do and its reader: the sdk's (one codec).
pub use busbar_plugin_sdk::host_side::codec::plane::{read_tick, Tick};

/// An `ADMIN_TICK` answer [`read_tick`] checked, kept whole: what it asks is read off it ([`TickAnswer::tick`]).
#[derive(Debug)]
pub struct TickAnswer(Vec<u8>);

impl TickAnswer {
    /// # Errors
    /// The bytes do not frame as records ([`read_tick`]).
    pub fn read(answer: Vec<u8>) -> Result<Self, RecErr> {
        read_tick(&answer)?;
        Ok(Self(answer))
    }

    /// What the answer asks, borrowed from it.
    #[must_use]
    pub fn tick(&self) -> Tick<'_> {
        Tick::of_checked(&self.0)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_channels_tests.rs"]
mod tests;

/// A cancel-safe open owned by the session, with no spawned task and no borrowed answer records.
struct PendingHold {
    opening: Option<BoxFut<'static, Result<Attached, RecordsDenied>>>,
    live: Option<Box<dyn Held>>,
}

impl Held for PendingHold {
    fn read_only(&self) -> bool {
        true
    }
    fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
        Err(RecordsDenied::Invalid)
    }
    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        Box::pin(async move {
            if let Some(opening) = self.opening.as_mut() {
                let result = opening.await;
                self.opening = None;
                let mut reply = busbar_plugin_sdk::records::Reply::new();
                let flags = match result {
                    Ok(attached) => {
                        busbar_ports::codec::plane::encode_chan_attach(
                            &mut reply,
                            attached.generation,
                            0,
                            false,
                            &[],
                        )
                        .ok()?;
                        self.live = Some(attached.held);
                        busbar_plugin_sdk::plane::P_CHANNEL
                    }
                    Err(_) => {
                        busbar_ports::codec::plane::encode_refusal(
                            &mut reply,
                            502,
                            busbar_plugin_sdk::fail::failed::F_UNAVAILABLE,
                            "the channel is unavailable",
                        )
                        .ok()?;
                        busbar_plugin_sdk::plane::P_ERROR
                    }
                };
                return Some(ChannelMsg::Piece {
                    from: busbar_plugin_sdk::plane::FROM_CORE,
                    flags,
                    bytes: bytes::Bytes::copy_from_slice(reply.as_bytes()),
                });
            }
            match self.live.as_mut() {
                Some(live) => live.recv().await,
                None => Some(ChannelMsg::Ended),
            }
        })
    }
}
