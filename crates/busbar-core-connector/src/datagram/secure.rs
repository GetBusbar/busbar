// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row "SECURE / keying": datagram TLS (DTLS 1.2) on one verified path, with the process's host
//! certificate, on the crypto facade's DTLS provider ([`crypto::dtls`]).
//!
//! The rules this file holds, each with its own red test (`secure_tests.rs`):
//! - the far certificate is compared with the digest the session stated (SECURE) after the handshake and
//!   before any key export: a mismatch exports nothing, reports no connection, opens no application data and
//!   yields [`SecureStep::Failed`]`(`[`FINGERPRINT_MISMATCH`]`)` (the session row audits it);
//! - a far certificate whose DER is larger than the 2,048-byte record buffer is refused by name,
//!   [`SecureStep::Failed`]`(`[`PEER_CERT_TOO_LARGE`]`)`, with the same nothing-keyed, nothing-opened outcome;
//! - only FP_SHA256 / FP_SHA384 / FP_SHA512 digests of exactly their length are taken (sha-1 and every other
//!   code are refused before a handshake exists);
//! - only the AEAD-GCM protection profiles are accepted (number 0x0007 AEAD_AES_128_GCM and 0x0008
//!   AEAD_AES_256_GCM, RFC 7714); the AES counter-mode profile (0x0001) is refused and exports nothing;
//! - the private key never leaves the crypto provider (the DTLS engine carries an opaque handle) and the host
//!   certificate shows only its fingerprint;
//! - exported keying material is held in a zeroing [`SecureVec`] and redacted in `Debug` ([`Keying`]).

use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use busbar_contract::crypto;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::transport::{FP_SHA256, FP_SHA384, FP_SHA512};

use super::{Keying, PeerDigest, SecureRole, SecureStep};
// The DTLS engine names its protection-profile type after the media keying RFC; one alias keeps that name here.
use dimpl::SrtpProfile as EngineProfile;

/// The protection profile number of AEAD_AES_128_GCM (RFC 7714 §14.2), as `Keying::profile` names it.
pub const PROFILE_AEAD_AES_128_GCM: u32 = 0x0007;
/// The protection profile number of AEAD_AES_256_GCM (RFC 7714 §14.2), as `Keying::profile` names it.
pub const PROFILE_AEAD_AES_256_GCM: u32 = 0x0008;

/// [`SecureStep::Failed`]: the far certificate did not hash to the digest the session stated (the session
/// audits `dtls_fingerprint_mismatch` on exactly this reason).
pub const FINGERPRINT_MISMATCH: &str = "fingerprint_mismatch";
/// [`SecureStep::Failed`]: the handshake negotiated a protection profile this host refuses.
pub const PROFILE_REFUSED: &str = "profile_refused";
/// [`SecureStep::Failed`]: the DTLS layer failed (a refused record, a handshake timeout, an unowed output).
pub const DTLS_FAILED: &str = "dtls_failed";
/// [`SecureStep::Failed`]: the far certificate's DER is larger than the association's record buffer
/// (`RECORD_BUF`, 2,048 bytes), which the engine hands it through; a larger one is refused, never truncated.
pub const PEER_CERT_TOO_LARGE: &str = "peer_cert_too_large";
/// [`SecureStep::Failed`]: the far end closed the association (close_notify).
pub const CLOSED_BY_PEER: &str = "closed_by_peer";
/// `DtlsAssociation::seal` before the handshake finished on a verified far certificate: nothing is sealed.
pub const NOT_SECURED: &str = "not_secured";

/// `DtlsHostCert::secure` refused the stated digest: an algorithm other than FP_SHA256/384/512 (sha-1
/// included) or a digest not exactly its algorithm's length. No handshake exists.
pub const DIGEST_REFUSED: &str = "digest_refused";
/// The crypto facade has no DTLS (a backend that states none, or a build without it).
pub const DTLS_UNAVAILABLE: &str = "dtls_unavailable";

/// The largest record the engine emits into the association's one output buffer.
const RECORD_BUF: usize = 2048;

/// The process's host certificate: a self-signed ECDSA P-256 certificate whose private key the crypto
/// backend minted and keeps. Seen only by its fingerprint text (`sha-256 AB:CD:…`).
pub struct DtlsHostCert {
    cert: crypto::dtls::DtlsCert,
    /// `sha-256 ` then the colon-separated upper-case hex of the SHA-256 of the certificate DER.
    text: String,
}

impl std::fmt::Debug for DtlsHostCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsHostCert")
            .field("fingerprint", &self.text)
            .finish_non_exhaustive()
    }
}

impl DtlsHostCert {
    /// The process's host certificate, minted once from the crypto facade's `dtls_self_signed` and the
    /// same `Arc` on every later call. Err when the facade has no DTLS (then no datagram session is secured).
    pub fn mint() -> Result<Arc<DtlsHostCert>, &'static str> {
        static HOST: OnceLock<Arc<DtlsHostCert>> = OnceLock::new();
        if let Some(host) = HOST.get() {
            return Ok(Arc::clone(host));
        }
        let fresh = Arc::new(Self::fresh()?);
        Ok(Arc::clone(HOST.get_or_init(|| fresh)))
    }

    /// A newly minted certificate (not the process's one: [`Self::mint`] keeps that).
    pub(crate) fn fresh() -> Result<DtlsHostCert, &'static str> {
        let cert = crypto::dtls::dtls_self_signed().map_err(|_| DTLS_UNAVAILABLE)?;
        let fingerprint = crypto::sha256(cert.der());
        let text = fingerprint_text(&fingerprint)?;
        Ok(DtlsHostCert { cert, text })
    }

    /// The certificate in the DTLS engine's form: the public DER and the backend's opaque key handle (never
    /// key bytes; only the facade's provider resolves it).
    fn engine_certificate(&self) -> dimpl::DtlsCertificate {
        let der = self.cert.der();
        let handle = self.cert.handle();
        let mut certificate = Vec::with_capacity(der.len());
        certificate.extend_from_slice(der);
        let mut private_key = Vec::with_capacity(handle.len());
        private_key.extend_from_slice(handle);
        dimpl::DtlsCertificate {
            certificate,
            private_key,
        }
    }
}

/// `sha-256 AB:CD:…` of a SHA-256 digest.
fn fingerprint_text(digest: &[u8; 32]) -> Result<String, &'static str> {
    let mut text = String::with_capacity(8 + digest.len() * 3);
    text.push_str("sha-256 ");
    for (i, b) in digest.iter().enumerate() {
        if i > 0 {
            text.push(':');
        }
        write!(text, "{b:02X}").map_err(|_| DTLS_FAILED)?;
    }
    Ok(text)
}

/// The digest length the algorithm code names; `None` for every code this host does not check (sha-1, 0,
/// unknown).
fn digest_len(alg: u32) -> Option<usize> {
    match alg {
        FP_SHA256 => Some(32),
        FP_SHA384 => Some(48),
        FP_SHA512 => Some(64),
        _ => None,
    }
}

impl DtlsHostCert {
    /// `<hash name> <colon-separated upper-case hex>` of the certificate (`sha-256 AB:CD:…`,
    /// `ConnIn.local_fingerprint`). The key never leaves the crypto provider.
    #[must_use]
    pub fn fingerprint_text(&self) -> &str {
        &self.text
    }

    /// A new association for one path with this certificate; the far end's certificate is compared with `peer`
    /// after the handshake and before any key export.
    ///
    /// # Errors
    /// [`DIGEST_REFUSED`] for a digest this host does not check, [`DTLS_UNAVAILABLE`] and [`DTLS_FAILED`] when
    /// the facade has no DTLS or the engine will not start.
    pub fn secure(
        &self,
        role: SecureRole,
        peer: PeerDigest,
        now: Instant,
    ) -> Result<DtlsAssociation, &'static str> {
        DtlsAssociation::new(self, role, peer, now)
    }
}

/// Datagram TLS on one verified path: built only by [`DtlsHostCert::secure`].
pub struct DtlsAssociation {
    role: SecureRole,
    /// The digest SECURE stated (algorithm and length already checked).
    peer: PeerDigest,
    /// `None` once failed: nothing further is sent, opened or exported.
    dtls: Option<dimpl::Dtls>,
    /// The engine's one output buffer, kept for the association's life.
    record: Vec<u8>,
    /// When [`DtlsAssociation::timeout`] is next owed.
    due: Option<Instant>,
    /// The whole-handshake limit, counted from the association's start (the engine's `handshake_timeout`,
    /// 40 s). The engine starts its own clock only at the first ClientHello, so a server whose far end never
    /// sends one would idle: until the handshake finishes, the association fails here whichever role it has.
    handshake_deadline: Instant,
    /// The far certificate hashed to the stated digest.
    peer_verified: bool,
    /// The handshake finished on a verified far certificate.
    connected: bool,
    /// Why the association failed, once it did.
    failed: Option<&'static str>,
}

impl std::fmt::Debug for DtlsAssociation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DtlsAssociation")
            .field("role", &self.role)
            .field("peer_verified", &self.peer_verified)
            .field("connected", &self.connected)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl DtlsAssociation {
    /// One association with `host`'s certificate. Refuses a digest this host does not check before any
    /// engine exists ([`DIGEST_REFUSED`]).
    fn new(
        host: &DtlsHostCert,
        role: SecureRole,
        peer: PeerDigest,
        now: Instant,
    ) -> Result<Self, &'static str> {
        if digest_len(peer.alg) != Some(peer.digest.len()) {
            return Err(DIGEST_REFUSED);
        }
        let provider = engine_provider()?;
        let config = dimpl::Config::builder()
            .with_crypto_provider(provider)
            // The far end must present a certificate: it is what the stated digest is checked against.
            .require_client_certificate(true)
            .build()
            .map_err(|_| DTLS_UNAVAILABLE)?;
        let handshake_deadline = now
            .checked_add(config.handshake_timeout())
            .ok_or(DTLS_UNAVAILABLE)?;
        let mut dtls = dimpl::Dtls::new_12(Arc::new(config), host.engine_certificate(), now);
        dtls.set_active(role == SecureRole::Client);
        dtls.handle_timeout(now).map_err(|_| DTLS_FAILED)?;
        Ok(DtlsAssociation {
            role,
            peer,
            dtls: Some(dtls),
            record: vec![0_u8; RECORD_BUF],
            // The first `timeout` drains what starting the engine owes (the client's first flight).
            due: Some(now),
            handshake_deadline,
            peer_verified: false,
            connected: false,
            failed: None,
        })
    }

    /// Whether `der` hashes, under the stated algorithm, to the stated digest (constant-time compare).
    fn peer_matches(&self, der: &[u8]) -> bool {
        let want = self.peer.digest.as_slice();
        match self.peer.alg {
            FP_SHA256 => crypto::ct_eq(&crypto::sha256(der), want),
            FP_SHA384 => crypto::ct_eq(&crypto::sha384(der), want),
            FP_SHA512 => crypto::ct_eq(&crypto::sha512(der), want),
            _ => false,
        }
    }

    /// Fail: drop the engine, take back everything this call put in `out` after `start` (no record of a
    /// failed association leaves), and say why once.
    fn fail(&mut self, reason: &'static str, out: &mut Vec<SecureStep>, start: usize) {
        self.dtls = None;
        self.due = None;
        self.connected = false;
        self.failed = Some(reason);
        out.truncate(start);
        out.push(SecureStep::Failed(reason));
    }

    /// Admit or refuse the exported material: only the AEAD-GCM profiles are exported.
    fn keyed(
        &mut self,
        material: &[u8],
        profile: EngineProfile,
        out: &mut Vec<SecureStep>,
        start: usize,
    ) {
        let Some(profile) = profile_number(profile) else {
            self.fail(PROFILE_REFUSED, out, start);
            return;
        };
        out.push(SecureStep::Keyed(Keying {
            profile,
            material: SecureVec::from(material),
        }));
    }

    /// Drain the engine's outputs into `out`.
    fn drive(&mut self, out: &mut Vec<SecureStep>, start: usize) {
        let mut record = std::mem::take(&mut self.record);
        while let Some(dtls) = self.dtls.as_mut() {
            match dtls.poll_output(&mut record) {
                dimpl::Output::Packet(p) => out.push(SecureStep::Send(owned(p))),
                dimpl::Output::PeerCert(der) => {
                    if !self.peer_matches(der) {
                        self.fail(FINGERPRINT_MISMATCH, out, start);
                        break;
                    }
                    self.peer_verified = true;
                }
                dimpl::Output::KeyingMaterial(km, profile) => {
                    if !self.peer_verified {
                        self.fail(FINGERPRINT_MISMATCH, out, start);
                        break;
                    }
                    self.keyed(&km, profile, out, start);
                }
                dimpl::Output::Connected => {
                    if !self.peer_verified {
                        self.fail(FINGERPRINT_MISMATCH, out, start);
                        break;
                    }
                    self.connected = true;
                }
                dimpl::Output::ApplicationData(d) => {
                    if !self.peer_verified {
                        self.fail(FINGERPRINT_MISMATCH, out, start);
                        break;
                    }
                    out.push(SecureStep::Opened(owned(d)));
                }
                // Before the far certificate is verified the engine's only output that can outgrow the buffer is
                // that certificate (its own packets are bounded by the 1,150-byte MTU, and application data is
                // not delivered yet), so the name is true; later it stays a plain DTLS failure.
                dimpl::Output::BufferTooSmall { .. } if !self.peer_verified => {
                    self.fail(PEER_CERT_TOO_LARGE, out, start);
                    break;
                }
                dimpl::Output::Timeout(t) => {
                    self.due = Some(if self.connected {
                        t
                    } else {
                        t.min(self.handshake_deadline)
                    });
                    break;
                }
                dimpl::Output::CloseNotify => {
                    self.fail(CLOSED_BY_PEER, out, start);
                    break;
                }
                _ => {
                    self.fail(DTLS_FAILED, out, start);
                    break;
                }
            }
        }
        self.record = record;
    }
}

/// The facade's DTLS provider as the engine's own type. With the facade's `dtls` feature (the root crates turn it
/// on) `crypto::dtls::DtlsProvider` IS `dimpl::crypto::CryptoProvider` and the answer passes through; a graph
/// without it (`-p busbar-core-connector`) has an uninhabited provider type and `dtls_provider` always answers
/// unavailable, so this answers [`DTLS_UNAVAILABLE`]. The whole answer is compared by type, never a provider
/// value, so the connector type-checks in both graphs with no feature or `cfg` of its own.
fn engine_provider() -> Result<dimpl::crypto::CryptoProvider, &'static str> {
    let answer: Box<dyn std::any::Any> = Box::new(crypto::dtls::dtls_provider());
    match answer.downcast::<Result<dimpl::crypto::CryptoProvider, crypto::Error>>() {
        Ok(answer) => (*answer).map_err(|_| DTLS_UNAVAILABLE),
        Err(_) => Err(DTLS_UNAVAILABLE),
    }
}

/// The protection profile number of a negotiated profile, `None` for every profile this host refuses (the
/// AES counter-mode one, and any the engine adds later).
fn profile_number(profile: EngineProfile) -> Option<u32> {
    match profile {
        EngineProfile::AEAD_AES_128_GCM => Some(PROFILE_AEAD_AES_128_GCM),
        EngineProfile::AEAD_AES_256_GCM => Some(PROFILE_AEAD_AES_256_GCM),
        _ => None,
    }
}

/// One owned copy of an engine output (the step outlives the engine's buffer).
fn owned(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len());
    v.extend_from_slice(bytes);
    v
}

impl DtlsAssociation {
    /// A datagram from the path that is a security record (core hands the session's datagrams to this object
    /// once SECURE ran on the path; what is not a record of it is the session's own and goes to `datagram`).
    pub fn input(&mut self, bytes: &[u8], now: Instant, out: &mut Vec<SecureStep>) {
        let start = out.len();
        let Some(dtls) = self.dtls.as_mut() else {
            return;
        };
        // The engine reads its clock from the last `handle_timeout`: bring it to this datagram's instant first
        // (its handshake and retransmit clocks are armed at it), as the engine's driving contract asks.
        if dtls.handle_timeout(now).is_err() || dtls.handle_packet(bytes).is_err() {
            self.fail(DTLS_FAILED, out, start);
            return;
        }
        self.drive(out, start);
    }

    /// Seal application data from the transport (SEND_TO with DG_SECURED) for this path.
    ///
    /// # Errors
    /// The reason the association cannot seal: it failed, or the handshake has not finished on a verified far
    /// certificate ([`NOT_SECURED`]).
    pub fn seal(&mut self, plain: &[u8], out: &mut Vec<SecureStep>) -> Result<(), &'static str> {
        if let Some(reason) = self.failed {
            return Err(reason);
        }
        if !(self.connected && self.peer_verified) {
            return Err(NOT_SECURED);
        }
        let start = out.len();
        let Some(dtls) = self.dtls.as_mut() else {
            return Err(DTLS_FAILED);
        };
        if dtls.send_application_data(plain).is_err() {
            self.fail(DTLS_FAILED, out, start);
            return Err(DTLS_FAILED);
        }
        self.drive(out, start);
        self.failed.map_or(Ok(()), Err)
    }

    /// Core ends the session normally: an established association sends its authenticated `close_notify`
    /// (RFC 6347 §4.2.7) so the far end learns of the close at once, not from silence. An association that
    /// failed or never finished its handshake on a verified far certificate sends nothing. The association is
    /// spent either way: nothing is sealed or opened after it.
    pub fn close(&mut self, out: &mut Vec<SecureStep>) {
        let established = self.failed.is_none() && self.connected && self.peer_verified;
        if established {
            let start = out.len();
            if let Some(dtls) = self.dtls.as_mut() {
                if dtls.close().is_err() {
                    self.fail(DTLS_FAILED, out, start);
                    return;
                }
                self.drive(out, start);
            }
        }
        self.dtls = None;
        self.due = None;
        self.connected = false;
    }

    /// The retransmit clock.
    pub fn timeout(&mut self, now: Instant, out: &mut Vec<SecureStep>) {
        if !self.due.is_some_and(|t| t <= now) {
            return;
        }
        let start = out.len();
        self.due = None;
        if !self.connected && now >= self.handshake_deadline {
            self.fail(DTLS_FAILED, out, start);
            return;
        }
        let Some(dtls) = self.dtls.as_mut() else {
            return;
        };
        if dtls.handle_timeout(now).is_err() {
            self.fail(DTLS_FAILED, out, start);
            return;
        }
        self.drive(out, start);
    }

    /// When `timeout` is next due.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        if self.failed.is_some() {
            return None;
        }
        self.due
    }
}

#[cfg(test)]
#[path = "secure_tests.rs"]
mod tests;
