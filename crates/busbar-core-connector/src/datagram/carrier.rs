// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The connector's [`DatagramCarrier`] and its [`DatagramLeg`]: what `busbar_kernel::media::Rendezvous` puts
//! core's rules in front of. Each `accept` and each `dial` binds a fresh UDP port for its one session on the
//! route's media listen address ([`MediaListeners`]; a route with none is `Unavailable` and binds nothing),
//! begins the session on it and starts the session's task ([`super::port`]). It holds at most
//! [`MAX_DATAGRAM_SESSIONS`](super::MAX_DATAGRAM_SESSIONS) sessions at once: one more is refused as capacity
//! (`RecordsDenied::Quota`) before its port is bound, and a session's slot comes back when its task ends.
//! The leg is the plane's handle on that session: dropping it ends the session and closes its port.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_kernel::config::min3::RouteMediaListens;
use busbar_kernel::media::{Carried, DatagramCarrier, DatagramLeg, LegPiece, Lines};
use busbar_kernel::plugin_records::RecordsDenied;
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_ports::transport::TransportPort;

use super::port::{self, Engine, Sessions, Shared, CLOSED};
use super::secure::DtlsHostCert;
use super::session::{DatagramSession, Deps, Effect, Side};
use super::target::EgressTargets;
use super::DatagramAudit;

/// How long `accept` and `dial` wait for the session's description (the transport's answer to the offer, or
/// its local offer) before the session is closed and the call answers `Unavailable`.
pub const RENDEZVOUS_WAIT: Duration = Duration::from_secs(10);

/// How long a dialled leg's `answer` waits, once the transport has taken the far end's answer, for the
/// answered lines before the session is closed and it answers `Unavailable`.
pub const ANSWER_WAIT: Duration = Duration::from_secs(30);

/// The end reason (audited) when the session stated no description within [`RENDEZVOUS_WAIT`].
pub const RENDEZVOUS_TIMEOUT: &str = "rendezvous_timeout";

/// The end reason (audited) when the answered lines did not settle within [`ANSWER_WAIT`].
pub const ANSWER_TIMEOUT: &str = "answer_timeout";

/// Where one plane instance's datagram sessions bind: its routes that declare media sessions and have a media
/// listen address in core config (`<plane>.routes.<id>.media.listen`). A route not here has none.
pub struct MediaListeners(BTreeMap<u32, IpAddr>);

impl MediaListeners {
    /// `instance`'s routes of `listens` that `declares` answers true for.
    #[must_use]
    pub fn of(instance: &str, listens: &RouteMediaListens, declares: impl Fn(u32) -> bool) -> Self {
        Self(
            listens
                .iter()
                .filter(|((plane, route), _)| &**plane == instance && declares(*route))
                .map(|((_, route), ip)| (*route, *ip))
                .collect(),
        )
    }

    /// No route of the instance serves media sessions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The address `route`'s datagram sessions bind their ports on (port 0 each); `None` = the route has none.
    #[must_use]
    pub fn bind_ip(&self, route: u32) -> Option<IpAddr> {
        self.0.get(&route).copied()
    }
}

/// Begin one session: route, side, the session's port, `ConnInfo.head`, the call's one clock reading.
type Open = dyn Fn(
        u32,
        Side,
        SocketAddr,
        &[u8],
        Instant,
        u64,
        &mut Vec<Effect>,
    ) -> Result<Box<dyn Engine>, RecordsDenied>
    + Send
    + Sync;

/// The connector's datagram carrier over one datagram transport: one UDP port and one task per session.
pub struct ConnectorDatagramCarrier {
    open: Box<Open>,
    listeners: MediaListeners,
    audit: Arc<DatagramAudit>,
    /// [`RENDEZVOUS_WAIT`] (shorter in tests).
    wait: Duration,
    /// The sessions held now, at most [`MAX_DATAGRAM_SESSIONS`](super::MAX_DATAGRAM_SESSIONS) (fewer in tests).
    sessions: Arc<Sessions>,
}

impl ConnectorDatagramCarrier {
    /// A carrier over `transport`: every session it begins judges its far addresses with `targets`, secures
    /// with `cert` and audits on `audit`.
    pub fn new(
        transport: Arc<dyn TransportPort>,
        listeners: MediaListeners,
        targets: Arc<EgressTargets>,
        cert: Arc<DtlsHostCert>,
        audit: Arc<DatagramAudit>,
    ) -> Self {
        let session_audit = Arc::clone(&audit);
        // Typed parameters: the closure is general over the borrows `Open` names.
        let open: Box<Open> = Box::new(
            move |route: u32,
                  side: Side,
                  local: SocketAddr,
                  head: &[u8],
                  now: Instant,
                  mono_ns: u64,
                  fx: &mut Vec<Effect>|
                  -> Result<Box<dyn Engine>, RecordsDenied> {
                let deps = Deps {
                    transport: Arc::clone(&transport),
                    route,
                    targets: Arc::clone(&targets),
                    cert: Arc::clone(&cert),
                    audit: Arc::clone(&session_audit),
                    accept_proven: super::proof::accept_proven,
                };
                let session = DatagramSession::begin(deps, side, local, head, now, mono_ns, fx)?;
                let engine: Box<dyn Engine> = Box::new(session);
                Ok(engine)
            },
        );
        Self::over(open, listeners, audit)
    }

    fn over(open: Box<Open>, listeners: MediaListeners, audit: Arc<DatagramAudit>) -> Self {
        ConnectorDatagramCarrier {
            open,
            listeners,
            audit,
            wait: RENDEZVOUS_WAIT,
            sessions: Sessions::new(super::MAX_DATAGRAM_SESSIONS),
        }
    }

    /// Take the session's slot (none left = capacity, `Quota`, before anything is bound), bind its port, begin
    /// the session on it (handing it `offer` when accepting), start its task and wait (bounded) for its
    /// description. The slot goes with the task and comes back when it ends; an early return gives it back.
    async fn carry(
        &self,
        route: u32,
        side: Side,
        head: &[u8],
        offer: Option<&str>,
    ) -> Result<(Box<str>, Leg), RecordsDenied> {
        let slot = self.sessions.admit().ok_or(RecordsDenied::Quota)?;
        let ip = self
            .listeners
            .bind_ip(route)
            .ok_or(RecordsDenied::Unavailable)?;
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| RecordsDenied::Unavailable)?;
        let socket = port::bind(ip).map_err(|_| RecordsDenied::Unavailable)?;
        let local = socket
            .local_addr()
            .map_err(|_| RecordsDenied::Unavailable)?;
        let socket =
            crate::io::register_on(&runtime, socket).map_err(|_| RecordsDenied::Unavailable)?;
        let mono_ns = crate::clock::now_ns();
        let now = crate::clock::instant_of(mono_ns);
        let mut fx = Vec::new();
        let engine = (self.open)(route, side, local, head, now, mono_ns, &mut fx)?;
        let shared = Shared::new(route, engine, fx, Arc::clone(&self.audit), now, mono_ns);
        // From here the leg owns the session: an early return or a cancelled call drops it and ends it.
        let leg = Leg {
            shared: Arc::clone(&shared),
            local,
        };
        runtime.spawn(port::run(Arc::clone(&shared), socket, slot));
        if let Some(offer) = offer {
            match shared.step(|engine, now, mono_ns, fx| engine.rendezvous(offer, now, mono_ns, fx))
            {
                Some(Ok(())) => {}
                Some(Err(denied)) => return Err(denied),
                None => return Err(RecordsDenied::Unavailable),
            }
        }
        let described = tokio::time::timeout(
            self.wait,
            shared.wait(|state| match state.rendezvous.take() {
                Some(text) => Some(Some(text)),
                None => state.ended.map(|_| None),
            }),
        )
        .await;
        match described {
            Ok(Some(text)) => Ok((text, leg)),
            Ok(None) => Err(RecordsDenied::Unavailable),
            Err(_) => {
                shared.finish(RENDEZVOUS_TIMEOUT, true);
                Err(RecordsDenied::Unavailable)
            }
        }
    }
}

impl DatagramCarrier for ConnectorDatagramCarrier {
    fn accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        Box::pin(async move {
            let (answer, leg) = self.carry(route, Side::Accept, &[], Some(offer)).await?;
            let leg: Box<dyn DatagramLeg> = Box::new(leg);
            Ok((answer, leg))
        })
    }

    fn dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        Box::pin(async move {
            let (offer, leg) = self.carry(route, Side::Dial, opening, None).await?;
            let leg: Box<dyn DatagramLeg> = Box::new(leg);
            Ok((offer, leg))
        })
    }
}

/// One datagram session as the plane's bridge holds it. Dropping it ends the session and closes its port.
struct Leg {
    shared: Arc<Shared>,
    /// The session's port.
    local: SocketAddr,
}

impl Drop for Leg {
    fn drop(&mut self) {
        self.shared.finish(CLOSED, false);
        tracing::debug!(local = %self.local, "datagram session leg dropped");
    }
}

impl DatagramLeg for Leg {
    fn settled(&self) -> BoxFut<'_, Result<Lines, RecordsDenied>> {
        Box::pin(self.shared.wait(|state| {
            if state.ended.is_some() {
                return Some(Err(RecordsDenied::Unavailable));
            }
            state.settled.clone().map(Ok)
        }))
    }

    fn answer<'a>(&'a self, description: &'a str) -> BoxFut<'a, Result<Lines, RecordsDenied>> {
        Box::pin(async move {
            match self
                .shared
                .step(|engine, now, mono_ns, fx| engine.rendezvous(description, now, mono_ns, fx))
            {
                Some(Ok(())) => {}
                Some(Err(denied)) => return Err(denied),
                None => return Err(RecordsDenied::Unavailable),
            }
            let answered = tokio::time::timeout(
                ANSWER_WAIT,
                self.shared.wait(|state| {
                    if state.ended.is_some() {
                        return Some(Err(RecordsDenied::Unavailable));
                    }
                    state.settled.clone().map(Ok)
                }),
            )
            .await;
            match answered {
                Ok(lines) => lines,
                Err(_) => {
                    self.shared.finish(ANSWER_TIMEOUT, true);
                    Err(RecordsDenied::Unavailable)
                }
            }
        })
    }

    fn close(&self) {
        self.shared.finish(CLOSED, false);
    }

    fn closed(&self) -> BoxFut<'_, ()> {
        Box::pin(self.shared.wait(|state| state.task_done.then_some(())))
    }

    fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.shared.lock().stream_kind(stream)
    }

    fn send<'a>(
        &'a self,
        stream: u64,
        flags: u32,
        payload: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            loop {
                // Read before the call: a `Writable` between the two moves it and the retry is at once.
                let epoch = self.shared.lock().writable;
                match self.shared.step(|engine, now, mono_ns, fx| {
                    engine.send(stream, flags, payload, now, mono_ns, fx)
                }) {
                    Some(Ok(true)) => return Ok(()),
                    Some(Ok(false)) => {}
                    Some(Err(denied)) => return Err(denied),
                    None => return Err(RecordsDenied::Unavailable),
                }
                let ended = self
                    .shared
                    .wait(|state| {
                        if state.ended.is_some() {
                            Some(true)
                        } else if state.writable != epoch {
                            Some(false)
                        } else {
                            None
                        }
                    })
                    .await;
                if ended {
                    return Err(RecordsDenied::Unavailable);
                }
            }
        })
    }

    fn next(&self) -> BoxFut<'_, Option<LegPiece>> {
        Box::pin(self.shared.wait(|state| match state.pop_piece() {
            Some(piece) => Some(Some(piece)),
            None => state.ended.map(|_| None),
        }))
    }
}

#[cfg(test)]
#[path = "carrier_tests.rs"]
mod tests;
