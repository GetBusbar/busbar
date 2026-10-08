// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DTLS (the secure datagram path) through the linked backend: dimpl's crypto provider and the per-session
//! self-signed certificate. Like TLS, the provider is never installed as a process default; every
//! association is built with [`dtls_provider`].
//!
//! DTLS grows beside the backend contract, not in it (`busbar_crypto_backend::API` is unchanged by it): this
//! module is always here, and the facade's `dtls` feature alone decides whether it reaches the
//! backend's DTLS items (checked by their own pinned contract block, src/contract_dtls.rs) or answers
//! [`Error::ProviderUnavailable`] naming none of them, so a backend that has no DTLS still builds.

#[cfg(feature = "dtls")]
use busbar_crypto_backend as b;

use crate::Error;

/// The crypto provider a DTLS association is built with: dimpl's `CryptoProvider` when this build
/// carries DTLS (feature `dtls`).
#[cfg(feature = "dtls")]
pub type DtlsProvider = dimpl::crypto::CryptoProvider;

/// The crypto provider a DTLS association is built with. This build carries no DTLS (feature `dtls`
/// is off), so none exists: [`dtls_provider`] answers [`Error::ProviderUnavailable`].
#[cfg(not(feature = "dtls"))]
#[derive(Debug)]
pub enum DtlsProvider {}

/// The dimpl crypto provider to build a DTLS association with. A backend that states no DTLS
/// (`supports(alg::DTLS_SRTP)` is false, a FIPS backend), or a build without the `dtls` feature,
/// answers [`Error::ProviderUnavailable`].
pub fn dtls_provider() -> Result<DtlsProvider, Error> {
    #[cfg(feature = "dtls")]
    {
        crate::power_on::gate();
        available()?;
        b::dtls_provider().map_err(crate::map)
    }
    #[cfg(not(feature = "dtls"))]
    {
        Err(Error::ProviderUnavailable)
    }
}

/// `Ok` when the linked backend states DTLS; a backend that states none is never asked.
#[cfg(feature = "dtls")]
fn available() -> Result<(), Error> {
    if b::supports(crate::alg::DTLS_SRTP) {
        Ok(())
    } else {
        Err(Error::ProviderUnavailable)
    }
}

/// The backend-held certificate a [`DtlsCert`] wraps: the backend's own with the `dtls` feature,
/// none without it.
#[cfg(feature = "dtls")]
type Held = b::DtlsCert;

/// No certificate exists in a build without the `dtls` feature.
#[cfg(not(feature = "dtls"))]
#[derive(Debug)]
enum Held {}

/// A per-session self-signed ECDSA P-256 certificate whose private key stays in the backend:
/// [`DtlsCert::handle`] is what dimpl carries in its place (`DtlsCertificate::private_key`), and
/// only [`dtls_provider`] resolves it. Dropping the certificate forgets the key.
#[derive(Debug)]
pub struct DtlsCert(Held);

impl DtlsCert {
    /// The certificate, DER (public).
    #[must_use]
    pub fn der(&self) -> &[u8] {
        #[cfg(feature = "dtls")]
        {
            self.0.der()
        }
        #[cfg(not(feature = "dtls"))]
        {
            match self.0 {}
        }
    }

    /// The opaque handle naming the backend-held private key (not key material).
    #[must_use]
    pub fn handle(&self) -> &[u8] {
        #[cfg(feature = "dtls")]
        {
            self.0.handle()
        }
        #[cfg(not(feature = "dtls"))]
        {
            match self.0 {}
        }
    }
}

/// Mint a fresh per-session self-signed certificate. A backend that states no DTLS, or a build
/// without the `dtls` feature, answers [`Error::ProviderUnavailable`].
pub fn dtls_self_signed() -> Result<DtlsCert, Error> {
    #[cfg(feature = "dtls")]
    {
        crate::power_on::gate();
        available()?;
        b::dtls_self_signed().map(DtlsCert).map_err(crate::map)
    }
    #[cfg(not(feature = "dtls"))]
    {
        Err(Error::ProviderUnavailable)
    }
}
