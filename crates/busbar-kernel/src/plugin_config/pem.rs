// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An operator PEM CA at a D_TRUST_PATH node, read through rustls-pki-types' PEM reader (no PEM parser of our
//! own) into a [`TrustAnchor`]: one or more certificates and the SHA-256 of their DER, in order. Each certificate
//! is judged by the crypto facade's trust-anchor rule (`crypto::tls::check_trust_anchor`) when the configuration
//! is read, so an anchor that could never verify a far end is refused at boot and at apply, not first at a dial.

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;

use super::TrustAnchor;

/// The certificates of `text`, each a usable trust anchor at `now`. Err = core text for the refusal (not PEM, a
/// malformed section, no CERTIFICATE section, a private key in the bundle, or a certificate that cannot be a root),
/// never repeating the text.
pub(super) fn trust_anchor(text: &str, now: std::time::SystemTime) -> Result<TrustAnchor, String> {
    if text.contains("PRIVATE KEY-----") {
        return Err("holds a private key; a trust anchor is public certificates only".to_owned());
    }
    let mut der = Vec::new();
    for cert in CertificateDer::pem_slice_iter(text.as_bytes()) {
        let cert = cert.map_err(|_| "is not a PEM certificate bundle".to_owned())?;
        der.push(cert.as_ref().to_vec());
    }
    if der.is_empty() {
        return Err("is not a PEM certificate bundle".to_owned());
    }
    for (k, cert) in der.iter().enumerate() {
        busbar_contract::crypto::tls::check_trust_anchor(cert, now).map_err(|why| {
            if der.len() > 1 {
                format!("is not a usable trust anchor: certificate {k}: {why}")
            } else {
                format!("is not a usable trust anchor: {why}")
            }
        })?;
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(der.len());
    for d in &der {
        parts.push(d.as_slice());
    }
    let sha256 = busbar_contract::crypto::sha256_parts(&parts);
    Ok(TrustAnchor { der, sha256 })
}
