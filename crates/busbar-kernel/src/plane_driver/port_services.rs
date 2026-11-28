// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel services the core-resolved intents run on (IF §12.1, §12.11): what [`KernelIntents`] holds beside
//! its records, push queue and signals. A service not installed answers its fail-closed value (no grant, an
//! internal destination, a refused issue), never an unchecked yes.
//!
//! [`KernelIntents`]: super::port_intents::KernelIntents

use std::sync::Arc;

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{P_END, P_HEAD};

use super::plane_judge::PlaneJudge;
use super::port_channels::Held;
use crate::channels::ChannelMsg;
use crate::media::{DatagramCarrier, MediaBridge, Rendezvous};
use crate::plane_grants::{Entitlements, Tickets};
use crate::plugin_records::RecordsDenied;

/// The services behind the intents. `Default` installs none.
#[derive(Clone, Default)]
pub struct Services {
    /// ENTITLE (§12.11).
    pub entitlements: Option<Arc<dyn Entitlements>>,
    /// JUDGE (§12.1).
    pub judge: Option<PlaneJudge>,
    /// I_ISSUE_FOR_RESOURCE (§12.11): the credential issuing store.
    pub tickets: Option<Arc<dyn Tickets>>,
    /// The connections store behind RF_CONNECT_URL and connection status (§12.12).
    pub connections:
        Option<Arc<crate::connections::StoreConnections<Arc<crate::plugin_records::StoreRecords>>>>,
    /// SIGHT and TRUST (§12.14).
    pub trust: Option<Arc<crate::trust::plane_book::CoreTrustBook>>,
    /// RENDEZVOUS (§12.13).
    pub media: Option<Arc<Rendezvous<dyn DatagramCarrier>>>,
    /// Member-set health: the live lane state of the serving generation's member sets.
    pub sets: Option<Arc<super::LiveMemberSets>>,
}

/// A media session's bridge, held by the plane session under its exchange: dropping it closes the media session.
/// It carries the session's flows: an EX_MSG on the exchange goes to the leg on its stream ([`Held::carry`]), and
/// the leg's pieces (each stream's core-written P_HEAD, its messages, its end) come back on the exchange,
/// FROM_CLIENT for an accepted leg and FROM_UPSTREAM for a dialled one ([`Held::recv`]). A message of the leg on a
/// stream whose head this holder has not delivered (none yet, or the stream already ended) is never delivered.
pub struct MediaHeld {
    bridge: MediaBridge,
    /// The streams whose P_HEAD reached the plane and whose P_END has not: the only ones a message is delivered on.
    headed: foldhash::HashSet<u64>,
    /// When the media session opened: its unit's ceiling runs from here, and its closed row states how long it lasted.
    opened: std::time::Instant,
}

impl MediaHeld {
    #[must_use]
    pub fn new(bridge: MediaBridge) -> Self {
        Self {
            bridge,
            headed: foldhash::HashSet::default(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "no allocation: one clock read per media session open, the start its ceiling and closed row run from"
                )
            )]
            opened: std::time::Instant::now(),
        }
    }

    /// Whether the leg's piece `flags` + `bytes` may reach the plane, updating the headed streams: a P_HEAD opens
    /// its stream (once), a message needs an open one, a P_END needs one and closes it. A piece too short to name
    /// its stream (the sdk's U64Rec prefix) never does.
    fn delivers(&mut self, flags: u32, bytes: &[u8]) -> bool {
        use busbar_plugin_sdk::records::{read_prefix, U64Rec};
        let Some((U64Rec { value: stream }, _)) = read_prefix::<U64Rec>(bytes) else {
            return false;
        };
        if flags & P_HEAD != 0 {
            return self.headed.insert(stream);
        }
        if flags & P_END != 0 {
            return self.headed.remove(&stream);
        }
        self.headed.contains(&stream)
    }
}

impl Held for MediaHeld {
    /// A media session has no channel: a message without its stream is refused ([`Held::carry`] carries).
    fn send<'a>(
        &'a mut self,
        _message: &'a [u8],
        _ask: bool,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }

    fn carry<'a>(
        &'a mut self,
        message: &'a [u8],
        stream: u64,
        flags: u32,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.bridge.send(stream, flags, message)
    }

    fn ready(&mut self, _tail: &[u8]) -> Result<(), RecordsDenied> {
        Ok(())
    }

    fn rendezvous(&self) -> bool {
        true
    }

    fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.bridge.stream_kind(stream)
    }

    fn remote<'a>(&'a mut self, description: &'a str) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(self.bridge.remote(description))
    }

    fn refusal(&self) -> Option<&str> {
        self.bridge.refusal()
    }

    fn opening(&mut self) -> BoxFut<'_, Result<Box<[u8]>, RecordsDenied>> {
        self.bridge.opening()
    }

    /// The leg's next piece the plane may see; `Ended` once the session has closed. Cancel safe: a piece is taken
    /// from the leg only when its `next` returns it, and judged and returned with no await between.
    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        Box::pin(async move {
            loop {
                let Some((from, piece)) = self.bridge.next().await else {
                    return Some(ChannelMsg::Ended);
                };
                if self.delivers(piece.flags, &piece.bytes) {
                    return Some(ChannelMsg::Piece {
                        from,
                        flags: piece.flags,
                        bytes: piece.bytes.into(),
                    });
                }
                tracing::debug!(
                    flags = piece.flags,
                    "a media piece on a stream with no head was not delivered"
                );
            }
        })
    }

    fn media_opened(&self) -> Option<std::time::Instant> {
        Some(self.opened)
    }

    fn close_now(&mut self) {
        self.bridge.close();
    }
}
