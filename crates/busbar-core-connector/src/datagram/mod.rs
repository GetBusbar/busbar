// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic datagram carrier (D-MEDIA-GENERIC-PATH, MIN-3 IF §12.13): what core owns of a datagram session
//! a transport-kind image frames. Core knows the kind, never the protocol: it binds one UDP port per session
//! (no demultiplexing key, no packet parsing), judges every far address a session names (PATH_TARGET) with the
//! egress guard, accepts a session's own reachability proof (PATH_PROVEN) only for an address core itself heard
//! from after core first sent to it, holds sends to an unproven path to a small budget, secures datagrams on a
//! proven path (SECURE: datagram TLS with the host certificate, the far certificate checked against the digest
//! the session stated) and ends a session whose bound path falls silent. The kernel's
//! [`busbar_kernel::media`] rules sit in front of it; this module implements its
//! [`DatagramCarrier`](busbar_kernel::media::DatagramCarrier) and [`DatagramLeg`](busbar_kernel::media::DatagramLeg).
//!
//! The shared vocabulary of the rows that build it lives here; each row owns one file:
//!
//! | file | row | owns |
//! |---|---|---|
//! | `paths.rs` | contract | [`Paths`]: the session's path table (made, heard, verified, bound) |
//! | `budget.rs` | unproven-path caps | [`budget::UnprovenBudget`] |
//! | `proof.rs` | PATH_PROVEN acceptance | `fn accept_proven(&Path, now) -> Result<(), PathRefusal>` |
//! | `liveness.rs` | liveness | [`liveness::Liveness`] |
//! | `target.rs` | PATH_TARGET + egress | `EgressTargets` ([`TargetJudge`]) |
//! | `secure.rs` | SECURE / keying | `DtlsAssociation` ([`PathSecurity`]) on the crypto facade's DTLS |
//! | `port.rs`, `session.rs`, `carrier.rs` | session / port bind | the UDP port per session, the transport session task, the kernel traits |

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use busbar_kernel::audit::auditlog::AuditRowInput;

pub mod budget;
pub mod carrier;
pub mod liveness;
pub mod paths;
pub mod port;
pub mod proof;
pub mod secure;
pub mod session;
pub mod target;

pub use paths::{Path, Paths};

/// A path id: the number a session's EV_PATH and SEND_TO name. Never 0 (0 = "none" in PathReqRec.from).
pub type PathId = u32;

/// The most live paths one session holds (made by PATH_TARGET or by a datagram heard from a new address).
/// A further one is refused ([`PathRefusal::Full`]); an attack bound with a red test, not a tuning knob.
pub const MAX_PATHS: usize = 64;

/// The most of [`MAX_PATHS`] that paths made by hearing alone and not verified may hold: a further heard address
/// evicts the one heard from longest ago (never a targeted, verified or bound path; the evicted id is gone,
/// EV_PATH PATH_GONE). Spoofed sources therefore never lock out the real caller, and a PATH_TARGET always finds
/// room among the other 48. An attack bound with a red test, not a tuning knob.
pub const HEARD_MAX_PATHS: usize = 16;

/// How many datagrams from sources with no path one session admits (makes heard paths of) per second; the rest
/// are dropped and counted (`DatagramSession::unadmitted`), never one log line per packet.
pub const NEW_SOURCES_PER_SECOND: u32 = 50;

/// A bound path that has not been heard from for this long ends the session (liveness, row "liveness").
pub const SILENCE_LIMIT: Duration = Duration::from_secs(30);

/// The largest datagram core sends to a path that is not verified (row "unproven-path caps").
pub const UNPROVEN_MAX_DATAGRAM: usize = 600;

/// How many datagrams per second core sends to one path that is not verified (row "unproven-path caps").
pub const UNPROVEN_PER_SECOND: u32 = 20;

/// The most datagram sessions one carrier (one per plane instance) holds at once: each holds one UDP port and
/// one task. A further accept or dial is refused as capacity (`RecordsDenied::Quota`, the kernel's 429 "the
/// media session limit is reached") before any port is bound; a session's slot comes back when its task ends.
/// An attack bound with a red test, not a tuning knob: the route's media config names an address, no range.
pub const MAX_DATAGRAM_SESSIONS: usize = 1024;

/// The one rule of every unverified path (MEDIA-CARRIER S1): the bytes core sends it never exceed its grant plus
/// this many times the bytes core received from it on the session's port.
pub const REFLECTION_FACTOR: u64 = 3;

/// The grant of a path made by an admitted PATH_TARGET: 16 datagrams of [`UNPROVEN_MAX_DATAGRAM`] bytes, enough
/// for the session's first checks toward an address that has not answered yet. A path made by hearing (inbound)
/// has a grant of 0: it is sent at most [`REFLECTION_FACTOR`] times what it sent.
pub const TARGET_GRANT: u64 = 9_600;

/// The most paths one session makes by PATH_TARGET in its whole life (a heard path a PATH_TARGET names counts
/// once too). Forgetting a path (PATH_GONE) gives nothing back; the next PATH_TARGET past it is refused
/// (EV_PATH PATH_REJECTED, counted).
pub const MAX_TARGETED_PATHS: u32 = 256;

/// The most datagrams per rolling second core sends to unverified paths of one session, all paths together.
pub const SESSION_UNPROVEN_PER_SECOND: u32 = 100;

/// Why core refused a path step. Each refusal is answered to the session as EV_PATH(PATH_DENIED) (egress) or
/// EV_PATH(PATH_REJECTED) (everything else), and audited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRefusal {
    /// PATH_TARGET named an address the egress guard refuses (audit `datagram_target_denied`).
    Denied,
    /// PATH_PROVEN for a path core never heard from after it first sent to it, an unknown path, a bind of a path
    /// that is not verified, or SECURE on a path that is not verified.
    Rejected,
    /// The session already holds [`MAX_PATHS`] paths, or a PATH_TARGET past the [`MAX_TARGETED_PATHS`] the session
    /// made in its life.
    Full,
}

/// Row "PATH_TARGET + egress": judge one far address a session named before a path id exists or any byte is
/// sent to it. `route` is the plane route whose session opened the datagram session (its egress class).
pub trait TargetJudge: Send + Sync + 'static {
    /// Ok = the address may become a path; Err(Denied) = never a byte to it.
    fn judge(&self, route: u32, addr: SocketAddr) -> Result<(), PathRefusal>;
}

/// The digest algorithm and value a session stated in SECURE (`SecureRec.alg` FP_*, the tail).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDigest {
    /// FP_SHA256, FP_SHA384 or FP_SHA512 (sha-1 is refused before this exists).
    pub alg: u32,
    /// The digest bytes, exactly the algorithm's length.
    pub digest: Vec<u8>,
}

/// SECURE's role (`SecureRec.role` DTLS_CLIENT / DTLS_SERVER).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureRole {
    /// DTLS_CLIENT: core starts the handshake.
    Client,
    /// DTLS_SERVER: core answers it.
    Server,
}

/// Exported keying material for the session (EV_KEYING): the negotiated protection profile number and the
/// material, zeroed when dropped. Its `Debug` never shows the material.
pub struct Keying {
    /// The negotiated protection profile number (KeyingRec.profile).
    pub profile: u32,
    /// The exported material.
    pub material: busbar_contract::secure::SecureVec,
}

impl std::fmt::Debug for Keying {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keying")
            .field("profile", &self.profile)
            .field("material", &"[redacted]")
            .finish()
    }
}

/// What one step of a path's datagram security produced.
#[derive(Debug)]
pub enum SecureStep {
    /// A record to send on the path, as is.
    Send(Vec<u8>),
    /// Opened application data for the transport (`datagram(path, DG_SECURED, bytes)`).
    Opened(Vec<u8>),
    /// The handshake finished and the far certificate matched the stated digest: EV_KEYING.
    Keyed(Keying),
    /// The far certificate did not match (audit `dtls_fingerprint_mismatch`), the profile is not allowed, or the
    /// handshake failed: the path is closed with EV_PATH(PATH_REJECTED) and no keying is ever exported.
    Failed(&'static str),
}

/// Row "SECURE / keying": datagram security on ONE verified path, with the host certificate. The far end's
/// certificate is compared with the stated digest after the handshake and before any key export.
pub trait PathSecurity: Send {
    /// A datagram from the path that is a security record (core hands the session's datagrams to this object
    /// once SECURE ran on the path; what is not a record of it is the session's own and goes to `datagram`).
    fn input(&mut self, bytes: &[u8], now: Instant, out: &mut Vec<SecureStep>);
    /// Seal application data from the transport (SEND_TO with DG_SECURED) for this path.
    fn seal(&mut self, plain: &[u8], out: &mut Vec<SecureStep>) -> Result<(), &'static str>;
    /// The retransmit clock.
    fn timeout(&mut self, now: Instant, out: &mut Vec<SecureStep>);
    /// When `timeout` is next due.
    fn deadline(&self) -> Option<Instant>;
}

/// The host certificate datagram security presents (one per process), seen only by its fingerprint text
/// (`sha-256 AB:CD:…`, `ConnInfo.local_fingerprint`). The key never leaves the crypto provider.
pub trait HostCertificate: Send + Sync + 'static {
    /// `<hash name> <colon-separated upper-case hex>` of the certificate.
    fn fingerprint_text(&self) -> &str;
    /// A new security object for one path with this certificate.
    fn secure(
        &self,
        role: SecureRole,
        peer: PeerDigest,
        now: Instant,
    ) -> Result<Box<dyn PathSecurity>, &'static str>;
}

/// Where a [`DatagramAudit`] row goes: the node's audit chain in production ([`DatagramAudit::new`]).
pub type RowSink = Arc<dyn Fn(AuditRowInput) + Send + Sync>;

/// The audit rows the carrier writes on the real audit chain (never a log line standing in for it), resource
/// `plane:<instance>`: one plane instance's carrier and every session it begins write through one of these.
pub struct DatagramAudit {
    instance: Arc<str>,
    sink: RowSink,
}

impl DatagramAudit {
    /// Rows on the node's audit chain, for plane instance `instance`.
    #[must_use]
    pub fn new(instance: Arc<str>) -> Self {
        Self::with_sink(
            instance,
            Arc::new(|row| busbar_kernel::audit_ring::AUDIT.record_row(row)),
        )
    }

    /// Rows handed to `sink` (the chain's writer, or a test's).
    #[must_use]
    pub fn with_sink(instance: Arc<str>, sink: RowSink) -> Self {
        Self { instance, sink }
    }

    fn resource(&self) -> String {
        format!("plane:{}", self.instance)
    }

    /// A PATH_TARGET refused by egress: route, the refused address.
    pub fn target_denied(&self, route: u32, addr: SocketAddr) {
        (self.sink)(AuditRowInput {
            action: "datagram_target_denied".into(),
            resource: self.resource(),
            outcome: "rejected".into(),
            principal: "busbar".into(),
            kind: Some("plane".into()),
            instance: Some(self.instance.to_string()),
            severity: "warning".into(),
            message: format!("route={route} target={addr}"),
            ..Default::default()
        });
    }

    /// An address whose PATH_TARGET the egress judge refused sent to the session's own port itself and became a
    /// heard (inbound) path: route, the address.
    pub fn denied_then_heard(&self, route: u32, addr: SocketAddr) {
        (self.sink)(AuditRowInput {
            action: "datagram_denied_then_heard".into(),
            resource: self.resource(),
            outcome: "applied".into(),
            principal: "busbar".into(),
            kind: Some("plane".into()),
            instance: Some(self.instance.to_string()),
            severity: "warning".into(),
            message: format!("route={route} heard={addr}"),
            ..Default::default()
        });
    }

    /// The session ended after refusing `count` PATH_TARGETs without judging them (it had already written its
    /// most `datagram_target_denied` rows): route, the count. One closing row per session, only when `count > 0`.
    pub fn targets_refused_unjudged(&self, route: u32, count: u64) {
        (self.sink)(AuditRowInput {
            action: "datagram_targets_refused_unjudged".into(),
            resource: self.resource(),
            outcome: "rejected".into(),
            principal: "busbar".into(),
            kind: Some("plane".into()),
            instance: Some(self.instance.to_string()),
            severity: "warning".into(),
            message: format!("route={route} refused_unjudged={count}"),
            ..Default::default()
        });
    }

    /// The far certificate did not match the digest the session stated.
    pub fn fingerprint_mismatch(&self, route: u32) {
        (self.sink)(AuditRowInput {
            action: "dtls_fingerprint_mismatch".into(),
            resource: self.resource(),
            outcome: "rejected".into(),
            principal: "busbar".into(),
            kind: Some("plane".into()),
            instance: Some(self.instance.to_string()),
            severity: "warning".into(),
            message: format!("route={route}"),
            ..Default::default()
        });
    }

    /// A session ended by core: route and the static reason ("liveness", "paths_full", "budget", ...).
    pub fn session_ended(&self, route: u32, reason: &'static str) {
        (self.sink)(AuditRowInput {
            action: "datagram_session_ended".into(),
            resource: self.resource(),
            outcome: "completed".into(),
            principal: "busbar".into(),
            kind: Some("plane".into()),
            instance: Some(self.instance.to_string()),
            message: format!("route={route} reason={reason}"),
            ..Default::default()
        });
    }
}
