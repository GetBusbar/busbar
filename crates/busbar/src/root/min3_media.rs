// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DATAGRAM CARRIER AT BOOT (D-MEDIA-GENERIC-PATH, seam r-boot): whether a plane seat's RENDEZVOUS service
//! (`Services.media`) exists, decided once per boot generation from four inputs, every one of which must hold:
//! * the build's carrier table assigns the datagram carrier (`CARRIER_DATAGRAM`) to an opened transport whose
//!   describe states `FB_DATAGRAM` ([`datagram_transport`]). The table holds at most one image per carrier and
//!   validation already holds that image to the datagram role, so the transport core hands every datagram
//!   session to is that one instance, never a pick among several;
//! * the linked crypto states datagram TLS: the process host certificate mints ([`DtlsHostCert::mint`]);
//! * the plane's route declares media sessions (D_ROUTE_MEDIA, `PlanePort::route_media`);
//! * that route has a media listen address in core config (`<plane>.routes.<id>.media.listen`, an IP address).
//!
//! Otherwise `Services.media` stays `None` and RV_ACCEPT and the rendezvous dial answer `Unavailable`. The
//! certificate and transport are the generation's one each; each plane instance gets its own carrier over them
//! because route ids are numbered per plane, so one plane's route never binds on another plane's address. Every
//! far address a session names is judged by the generation's egress guard ([`EgressTargets`]) and every refusal
//! the carrier makes is a row of the node's audit chain ([`DatagramAudit`]), never a log line in its place.

use std::sync::Arc;

use busbar_contract::conn::codes::EGRESS_DEFAULT;
use busbar_core_connector::datagram::carrier::{ConnectorDatagramCarrier, MediaListeners};
use busbar_core_connector::datagram::secure::DtlsHostCert;
use busbar_core_connector::datagram::target::EgressTargets;
use busbar_core_connector::datagram::{DatagramAudit, HostCertificate};
use busbar_core_connector::guard::Guard;
use busbar_kernel::config::min3::RouteMediaListens;
use busbar_kernel::media::{DatagramCarrier, Rendezvous};
use busbar_plugin_abi::plane::CARRIER_DATAGRAM;
use busbar_plugin_abi::transport::FB_DATAGRAM;
use busbar_ports::transport::TransportPort;

use super::min3_boot::transports::ServedTransport;
use super::min3_framers::NativeFramers;

/// A seat's RENDEZVOUS service, as `Services.media` holds it.
pub(crate) type SeatRendezvous = Arc<Rendezvous<dyn DatagramCarrier>>;

/// The one transport core hands datagram sessions to: the instance the build's carrier table assigns the
/// datagram carrier (at most one by construction; [`MediaBoot::of`] holds it to `FB_DATAGRAM` again).
pub(crate) fn datagram_transport(framers: &NativeFramers) -> Option<&ServedTransport> {
    framers.for_carrier(CARRIER_DATAGRAM).ok()
}

/// The process's datagram host certificate, as the carrier sees it; `Err` when the linked crypto states no
/// datagram TLS.
pub(crate) fn host_certificate() -> Result<Arc<dyn HostCertificate>, &'static str> {
    DtlsHostCert::mint().map(|cert| cert as Arc<dyn HostCertificate>)
}

/// What one boot generation builds every seat's RENDEZVOUS over: its datagram transport, the host certificate,
/// its egress guard and its routes' media listen addresses.
pub(crate) struct MediaBoot {
    transport: Arc<dyn TransportPort>,
    cert: Arc<dyn HostCertificate>,
    guard: Arc<Guard>,
    listens: RouteMediaListens,
}

impl MediaBoot {
    /// The generation's media inputs, or `None` when no seat can have a RENDEZVOUS: no datagram transport (or
    /// one that does not state `FB_DATAGRAM`), no route of any plane with a media listen address, or no
    /// datagram TLS (`mint` refused; it is not asked while nothing could use it).
    pub(crate) fn of(
        datagram: Option<&ServedTransport>,
        mint: impl FnOnce() -> Result<Arc<dyn HostCertificate>, &'static str>,
        guard: Guard,
        listens: &RouteMediaListens,
    ) -> Option<Self> {
        let served = datagram?;
        if served.port.facts() & FB_DATAGRAM == 0 {
            tracing::warn!(
                transport = &*served.instance,
                "no media sessions: the datagram carrier's transport does not state the datagram role"
            );
            return None;
        }
        if listens.is_empty() {
            return None;
        }
        let cert = match mint() {
            Ok(cert) => cert,
            Err(why) => {
                tracing::warn!(
                    "no media sessions: the linked crypto serves no datagram TLS certificate ({why})"
                );
                return None;
            }
        };
        Some(Self {
            transport: Arc::clone(&served.port),
            cert,
            guard: Arc::new(guard),
            listens: listens.clone(),
        })
    }

    /// Plane instance `instance`'s RENDEZVOUS: `None` when none of its routes both declares media sessions
    /// (`declares`, the mounted port's D_ROUTE_MEDIA) and has a media listen address. A configured address on a
    /// route that declares none is never bound (named once at boot).
    pub(crate) fn rendezvous(
        &self,
        instance: &str,
        declares: impl Fn(u32) -> bool,
    ) -> Option<SeatRendezvous> {
        for (plane, route) in self.listens.keys() {
            if &**plane == instance && !declares(*route) {
                tracing::warn!(
                    plane = instance,
                    route,
                    "routes.{route}.media.listen is not served: the route declares no media sessions"
                );
            }
        }
        let listeners = MediaListeners::of(instance, &self.listens, declares);
        if listeners.is_empty() {
            return None;
        }
        let audit = Arc::new(DatagramAudit::new(Arc::from(instance)));
        // A plane route states no egress class of its own: every far address is judged under the default
        // class, which the guard resolves under the deployment's destination policy.
        let class_of: Arc<dyn Fn(u32) -> u32 + Send + Sync> = Arc::new(|_| EGRESS_DEFAULT);
        let targets = Arc::new(EgressTargets::new(
            Arc::clone(&self.guard),
            class_of,
            Arc::clone(&audit),
        ));
        let carrier = ConnectorDatagramCarrier::new(
            Arc::clone(&self.transport),
            listeners,
            targets,
            Arc::clone(&self.cert),
            audit,
        );
        let rendezvous: SeatRendezvous = Arc::new(Rendezvous::new(carrier));
        Some(rendezvous)
    }
}

#[cfg(test)]
#[path = "tests/min3_media.rs"]
mod tests;
