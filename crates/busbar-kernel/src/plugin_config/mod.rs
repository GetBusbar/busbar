// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config binder: secret, trust, dest and reference bindings of one instance's operator config (IF §12.7).
//! The frozen types and the trait are below; [`Binder`] (binder.rs) is core's one implementation of the trait.

mod binder;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod network_tests;
mod node_de;
mod pem;
mod pointer;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests;
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod wipe_tests;

pub(crate) use binder::check_projection;
pub use binder::{Binder, MAX_BINDINGS};

use busbar_plugin_sdk::host_side::caller::BoxFut;

/// An operator PEM CA as the trust anchor of an upstream's `tls.trust` (IF §12.1 `UpstreamTls::trust`): the reader
/// the binder uses for a D_TRUST_PATH node, under the same trust-anchor rule. Err = core text for the refusal (not
/// PEM, a malformed section, no certificate, a private key, or a certificate that cannot be a root), never the text.
///
/// # Errors
/// `text` holds no usable PEM certificate.
pub fn upstream_anchor(text: &str) -> Result<std::sync::Arc<TrustAnchor>, String> {
    // The read's one clock reading: the anchor's validity is judged now.
    pem::trust_anchor(text, std::time::SystemTime::now()).map(std::sync::Arc::new)
}

/// One instance's bindings. Index 0 is unused (handle 0 = none); handles are 1-based, ≤ 65,535.
/// Round 13: `refs` = (JSON Pointer of the concrete node, reference) for every D_REF_PATH node written as a reference.
pub struct Bindings {
    pub secrets: Vec<busbar_contract::secret_ref::SecretRef>,
    pub trust: Vec<TrustAnchor>,
    pub dests: Vec<std::sync::Arc<DestDef>>,
    pub refs: Vec<(Box<str>, busbar_contract::secret_ref::SecretRef)>,
}

// ROOT-BOOT: the interface is the loader's (IF §12.7, round 35 R7b): `Registry::new` names it and the Need
// handlers take it, so there is one `ConfigBinder`, and this module re-exports it with its types.
pub use busbar_ports::binder::{BindError, ConfigBinder, DestDef, RefSource, TrustAnchor};
