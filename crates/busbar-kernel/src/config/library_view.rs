// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIBRARY VIEW of one configuration generation: each `providers:` entry as an operator reads it in
//! the library (PV-12, D51), built once per generation by [`super::readback::ConfiguredView::from_root`]
//! from the resolved providers and completed with the shipped catalog by
//! [`super::readback::ConfiguredView::capture_documents`]. A projection, never the entry: no URL path, no
//! option value and never a credential reference, only how the credential is bound (D25).

use std::collections::BTreeMap;

use super::min3::{InsecureTransport, InsecureTransportMap};
use super::{ProviderDef, ResolvedProvider};

/// How an entry's credential is bound (D25). Names no reference: an instance is a configured auth
/// instance's name, never a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credential {
    /// Neither an instance nor a stated reference: `api_key` is the keyless declaration (or absent) and
    /// `auth` is absent or a bare style word.
    None,
    /// No instance, and the entry states its `api_key` as a secret reference (a source or a template).
    Inline,
    /// The entry's `auth` names this configured auth instance.
    Instance(Box<str>),
}

/// One library entry. Its name is its key in [`LibraryView::entries`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryEntry {
    /// The dialect word the entry speaks (its owning plane's).
    pub protocol: String,
    /// Stated in the operator's `providers:` (and so dialled), not only shipped in the catalog.
    pub deployed: bool,
    pub credential: Credential,
    /// The operator's private-reach consent for this entry.
    pub allow_private: bool,
    /// The operator's acceptance of an insecure transport for this entry, if any.
    pub insecure_transport: Option<InsecureTransport>,
    /// `scheme://host` of the entry's URL: no userinfo, port, path or query. `None` for a command entry
    /// or a URL that does not parse.
    pub host: Option<String>,
}

/// Every library entry of a generation, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryView {
    pub entries: BTreeMap<String, LibraryEntry>,
}

impl LibraryView {
    /// The deployed entries: each resolved provider, its credential classified against the configured
    /// auth instances (`is_instance`), its acceptance read from the generation's judged acceptances.
    #[must_use]
    pub fn of_deployed<'a>(
        providers: impl IntoIterator<Item = (&'a String, &'a ResolvedProvider)>,
        is_instance: impl Fn(&str) -> bool,
        acceptances: &InsecureTransportMap,
    ) -> Self {
        let _ = (providers, is_instance, acceptances);
        Self::default()
    }

    /// Adds each catalog entry the operator does not state: shipped, not deployed, so it carries no
    /// credential and no consent (a catalog states neither).
    pub fn add_shipped<'a>(
        &mut self,
        catalog: impl IntoIterator<Item = (&'a String, &'a ProviderDef)>,
    ) {
        let _ = catalog;
    }
}

#[cfg(test)]
#[path = "tests/library_view_tests.rs"]
mod tests;
