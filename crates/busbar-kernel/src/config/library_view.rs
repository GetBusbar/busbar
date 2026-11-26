// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LIBRARY VIEW of one configuration generation: each `providers:` entry as an operator reads it in
//! the library (PV-12, D51), built once per generation by [`super::readback::ConfiguredView::from_root`]
//! from the resolved providers and completed with the shipped catalog by
//! [`super::readback::ConfiguredView::capture_documents`]. A projection, never the entry: no URL path, no
//! option value and never a credential reference, only how the credential is bound (D25).

use std::collections::BTreeMap;

use busbar_contract::secret_ref::SecretRef;

use super::min3::{InsecureTransport, InsecureTransportMap, PROVIDERS_SECTION};
use super::{ProviderDef, ResolvedProvider};

/// The key of an entry's private-reach consent (core's, written in the operator's document only).
const ALLOW_PRIVATE_KEY: &str = "allow_private";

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

impl Credential {
    /// D25: an `auth` that names a configured auth instance is that instance; else a reference stated
    /// in the entry is inline; else none.
    fn of(auth: Option<&str>, api_key: &SecretRef, is_instance: &impl Fn(&str) -> bool) -> Self {
        match auth.filter(|name| is_instance(name)) {
            Some(name) => Self::Instance(name.into()),
            None => match api_key {
                SecretRef::Source(_) | SecretRef::Template(_) => Self::Inline,
                SecretRef::None => Self::None,
            },
        }
    }
}

/// One library entry. Its name is its key in [`LibraryView::entries`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryEntry {
    /// The wire format word the entry speaks (its owning plane's).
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
    /// The config block of the admitted plane declaring the entry's protocol (its owner), joined by
    /// [`LibraryView::join`]; `None` while no admitted plane declares it.
    pub plane: Option<String>,
    /// The paths of the owning plane's registrations that name this entry (`provider: <name>`),
    /// joined by [`LibraryView::join`].
    pub references: Vec<String>,
}

/// What one build joins onto its library view once its planes' registrations are declared
/// ([`LibraryView::join`]): the admitted planes and the registrations naming an entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryJoin {
    /// Each admitted plane: its config block and the protocol words it declares (`D_PROVIDER_PROTOCOL`).
    pub planes: Vec<(String, Vec<String>)>,
    /// Each registration naming a library entry: (its path, the entry's name).
    pub references: Vec<(String, String)>,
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
        let mut entries: BTreeMap<String, LibraryEntry> = providers
            .into_iter()
            .map(|(name, provider)| {
                let entry = LibraryEntry {
                    protocol: provider.protocol().to_owned(),
                    deployed: true,
                    credential: Credential::of(
                        provider.auth.as_ref().map(super::ProviderAuth::as_str),
                        &provider.api_key,
                        &is_instance,
                    ),
                    allow_private: provider
                        .table
                        .get(ALLOW_PRIVATE_KEY)
                        .and_then(|value| value.as_bool())
                        .unwrap_or(false),
                    insecure_transport: None,
                    host: host_of(&provider.base_url),
                    plane: None,
                    references: Vec::new(),
                };
                (name.clone(), entry)
            })
            .collect();
        for ((section, name), accepted) in acceptances {
            if &**section != PROVIDERS_SECTION {
                continue;
            }
            if let Some(entry) = entries.get_mut(&**name) {
                entry.insecure_transport = Some(accepted.clone());
            }
        }
        Self { entries }
    }

    /// Adds each catalog entry the operator does not state: shipped, not deployed, so it carries no
    /// credential and no consent (a catalog states neither).
    pub fn add_shipped<'a>(
        &mut self,
        catalog: impl IntoIterator<Item = (&'a String, &'a ProviderDef)>,
    ) {
        for (name, def) in catalog {
            self.entries
                .entry(name.clone())
                .or_insert_with(|| LibraryEntry {
                    protocol: def.protocol.clone(),
                    deployed: false,
                    credential: Credential::None,
                    allow_private: false,
                    insecure_transport: None,
                    host: host_of(&def.base_url),
                    plane: None,
                    references: Vec::new(),
                });
        }
    }

    /// Joins `join` onto this build's view: each entry to the admitted plane declaring its protocol,
    /// and each registration's path to the entry it names.
    pub fn join(&mut self, join: &LibraryJoin) {
        for entry in self.entries.values_mut() {
            entry.plane = join
                .planes
                .iter()
                .find(|(_, protocols)| protocols.iter().any(|word| *word == entry.protocol))
                .map(|(block, _)| block.clone());
        }
        for (path, name) in &join.references {
            if let Some(entry) = self.entries.get_mut(name) {
                entry.references.push(path.clone());
            }
        }
    }
}

/// `scheme://host` of `url`; never its userinfo, port, path or query.
fn host_of(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let host = url.host_str()?;
    Some(format!("{}://{host}", url.scheme()))
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/library_view_tests.rs"]
mod tests;
