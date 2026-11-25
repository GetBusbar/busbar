// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The TLS seam's cold text (`crate::tls`): the refusal values, failure records and handshake
//! refusal words it builds only when a dial is refused or a handshake fails, called out of line.

use std::fmt::Write as _;

use busbar_contract::crypto;

use crate::tls::store::{dialled, Anchor, Entry, TrustStore};

/// The text a refusal `e` of a DIALLED handshake is reported with: rustls's own words, plus one
/// sentence for an unknown issuer or a CA certificate served as the leaf, and exactly rustls's
/// words for every other kind. Never prefixed: it is the connection's cause text.
#[cold]
pub(crate) fn handshake_refusal(e: &rustls::Error) -> String {
    use rustls::{CertificateError, Error};
    let mut words = String::new();
    let _ = write!(words, "{e}");
    let more = match e {
        Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            ": the server's certificate does not chain to a root busbar trusts for this \
             destination (the bundled public roots plus any CA configured for it); a \
             cert_spki/mtls pin is checked in addition to the chain, not instead of it"
        }
        _ if crypto::tls::ca_used_as_end_entity(e) => {
            ": the server presents a CA certificate (CA:TRUE) as its own; it needs a leaf \
             certificate with CA:FALSE"
        }
        _ => "",
    };
    words.push_str(more);
    words
}
/// THE NOT-TRUSTED CLASS of a refused handshake: the far end's certificate does not name the host it
/// was dialled at, its key is not one the destination is pinned to ([`PIN_REFUSED`], the pinned-key
/// verifier's refusal), or its certificate chains to no root the destination trusts (an unknown issuer:
/// PM-DECIDES-1124 (6); rustls checks the chain before the name and the pinned verifier checks it before
/// the pin, so a TLS-intercepting proxy with its own CA lands here even on a pinned destination, as does a
/// chain whose intermediate the far end does not send and the dial does not hold). A certificate NOT SIGNED
/// BY THE KEY OF ITS NAMED ISSUER (`BadSignature`) is an unknown issuer too: webpki reports it in place of
/// `UnknownIssuer` when a trusted root carries the issuer name the forged chain claims, which an interceptor
/// copies at will, so the same far end must never read as an ordinary failure for having copied a name
/// (rustls also reports a far end that cannot prove its certificate's key so: not trusted alike).
/// `None` for every other refusal (an expired or not-yet-valid certificate, a bad encoding, a protocol
/// fault): those stay the destination's ordinary connection-security failure. Revocation is not checked on
/// an upstream dial (no CRL or OCSP is configured), so a revoked certificate is never refused as such.
///
/// [`PIN_REFUSED`]: crate::tls::client::PIN_REFUSED
#[cold]
#[must_use]
pub(crate) fn untrusted(e: &rustls::Error) -> Option<busbar_contract::conn::Untrusted> {
    use busbar_contract::conn::Untrusted;
    use rustls::{CertificateError, Error};
    match e {
        Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => Some(Untrusted::NameMismatch),
        Error::InvalidCertificate(
            CertificateError::UnknownIssuer | CertificateError::BadSignature,
        ) => Some(Untrusted::UnknownIssuer),
        Error::General(text) if text == crate::tls::client::PIN_REFUSED => {
            Some(Untrusted::PinMismatch)
        }
        _ => None,
    }
}

/// The trigger word a refused handshake `e` is recorded under (BUSBAR-5047): `pin_mismatch`,
/// `name_mismatch` or `unknown_issuer` where [`untrusted`] classes it so, `other` for every other
/// refusal. Taken from the rustls variant, never from free text.
#[cold]
#[must_use]
pub(crate) fn trigger(e: &rustls::Error) -> &'static str {
    untrusted(e).map_or("other", busbar_contract::conn::Untrusted::word)
}

/// THE ONE RECORD OF A REFUSED HANDSHAKE (BUSBAR-5047): when `e` is a verification refusal
/// ([`crate::egress_audit::is_verification`]), one line and the one durable
/// `egress.tls_verification_failed` record for `authority`, judged by `judge`, under `e`'s
/// [`trigger`]. Any other error (a protocol fault, an alert the peer sent) writes nothing.
#[cold]
pub(crate) fn audit_refusal(
    authority: &str,
    judge: &crate::egress_audit::Judge,
    e: &rustls::Error,
) {
    if crate::egress_audit::is_verification(e) {
        crate::egress_audit::tls_refused(
            authority,
            trigger(e),
            &handshake_refusal(e),
            judge,
            &mut None,
        );
    }
}

/// A DIALLED handshake's refusal `e` as the connection's failure: stage SECURITY in
/// [`handshake_refusal`]'s words, marked not trusted where [`untrusted`] classes it so. THE SINGLE
/// CLASSIFICATION of a native dial's handshake refusal, and with the post-handshake pin check the
/// only place its BUSBAR-5047 record is written: `audited` names the dialled authority and the store
/// that judged it when this refusal is the handshake's own ([`audit_refusal`]); `None` at the
/// end-of-stream read, which never writes one.
#[cold]
pub(crate) fn handshake_failed(
    e: &rustls::Error,
    audited: Option<(&str, &crate::egress_audit::Judge)>,
) -> crate::native_dial::NativeFailure {
    if let Some((authority, judge)) = audited {
        audit_refusal(authority, judge, e);
    }
    let text = handshake_refusal(e);
    match untrusted(e) {
        Some(why) => crate::native_dial::NativeFailure::untrusted(why, text),
        None => crate::native_dial::NativeFailure::at(crate::native_dial::stage::SECURITY, text),
    }
}

impl TrustStore {
    /// The entries matching `host`, as written (for a refusal's or a failure's record).
    #[must_use]
    #[cold]
    pub fn matched(&self, host: &str) -> Vec<String> {
        let Some(d) = dialled(host) else {
            return Vec::new();
        };
        self.entries
            .iter()
            .filter(|e| !e.plaintext && e.matcher.matches(&d))
            .map(|e| e.shown.clone())
            .collect()
    }

    /// The fingerprints of the operator anchors in force for `host` (never the base set's).
    #[must_use]
    #[cold]
    pub fn fingerprints_for(&self, host: &str) -> Vec<String> {
        let withdrawn = self.withdrawn.read().expect("withdrawn");
        let Some(d) = dialled(host) else {
            return Vec::new();
        };
        let matched: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| !e.plaintext && e.matcher.matches(&d))
            .collect();
        let own = matched.iter().flat_map(|e| e.anchors.iter());
        let replaces = matched.iter().any(|e| !e.anchors.is_empty())
            && !matched.iter().any(|e| e.include_roots);
        let global: Box<dyn Iterator<Item = &Anchor>> = if replaces {
            Box::new(std::iter::empty())
        } else {
            Box::new(self.global.iter())
        };
        own.chain(global)
            .filter(|a| !withdrawn.contains(&a.sha256))
            .map(Anchor::fingerprint)
            .collect()
    }
}
