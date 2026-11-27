// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The native section recognizer's kernel hook (WP1-GAP-plane-sections r3, section 2.2).
//!
//! A top-level key is a core section ([`core_keys`], taken from `DeployCfg`'s own typed parse,
//! never literals), or the section of an admitted plane instance, or refused. A plane's section
//! is written under its root term ([`section_key`], DESIGN-REFINE G2); the instance name stays the
//! instance's identity, which every reader of a recognized section is keyed by. The instances
//! arrive as the grammar's [`ItemKind::Section`] items and their keys as the grammar's section
//! keys, which the root fills from the loader's `plane_sections`. Reading them runs no plugin
//! code. Nothing here consults the legacy plane declaration registry.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::{Mutex, OnceLock, PoisonError};

use super::grammar::{Grammar, ItemKind};
use super::DeployCfg;

/// Instance names and section keys live as long as the process: they come from admitted images,
/// a small set that a reload repeats, so each distinct name is interned once.
fn intern(name: &str) -> &'static str {
    static NAMES: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
    let mut names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = names.get(name) {
        return found;
    }
    let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.insert(leaked);
    leaked
}

/// [`Grammar::section_key_of`] as a process-lifetime name: the configured-sections set
/// (`RootCfg::plane_sections`) holds section keys, the names `PlaneDecl::config_section` states.
pub(crate) fn section_key_static(grammar: &Grammar, instance: &str) -> &'static str {
    intern(grammar.section_key_of(instance))
}

/// The top-level key of a plane instance's section: the root term the plane states, else its
/// instance name. A term that is a core section's key yields the instance name (a plane cannot take
/// a core key; ROOT-TERM-CUT: a term that is no core key may be stated by a plane as its root term).
#[must_use]
pub fn section_key<'a>(root_term: Option<&'a str>, instance: &'a str) -> &'a str {
    root_term
        .filter(|term| !is_core_key(term))
        .unwrap_or(instance)
}

/// The admitted plane sections one read recognizes: each top-level key, with the instance it is
/// the section of; each instance's declared registration pointers ([`Grammar::registration_paths_of`]);
/// and the top-level sections the admitted planes require ([`Grammar::required_sections_of`]), as
/// `(instance, section)` pairs, each once, in instance order; and the one root section the linked
/// crypto backend owns
/// ([`busbar_contract::crypto::CONFIG_SECTION`]), if it names one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SectionNames(
    BTreeMap<&'static str, &'static str>,
    BTreeMap<&'static str, Vec<String>>,
    Vec<(&'static str, &'static str)>,
    Option<&'static str>,
);

impl SectionNames {
    pub(crate) fn of(grammar: &Grammar) -> Self {
        let sections = grammar
            .items
            .iter()
            .filter(|item| item.kind == ItemKind::Section);
        Self(
            sections
                .clone()
                .map(|item| {
                    (
                        intern(grammar.section_key_of(&item.name)),
                        intern(&item.name),
                    )
                })
                .collect(),
            sections
                .clone()
                .map(|item| {
                    let paths = grammar.registration_paths_of(&item.name).to_vec();
                    (intern(&item.name), paths)
                })
                .filter(|(_, paths)| !paths.is_empty())
                .collect(),
            sections
                .flat_map(|item| {
                    let instance = intern(&item.name);
                    grammar
                        .required_sections_of(&item.name)
                        .iter()
                        .map(move |section| (instance, intern(section)))
                })
                .fold(Vec::new(), |mut required, pair| {
                    if !required.contains(&pair) {
                        required.push(pair);
                    }
                    required
                }),
            None,
        )
        .with_backend_section(busbar_contract::crypto::CONFIG_SECTION)
    }

    /// These names with `section` as the crypto backend's root section: [`Self::of`] passes the
    /// linked backend's [`busbar_contract::crypto::CONFIG_SECTION`].
    pub(crate) fn with_backend_section(mut self, section: Option<&'static str>) -> Self {
        self.3 = section;
        self
    }

    /// The root section the crypto backend owns, if it names one: read raw by the pre-pass and
    /// handed, unread by core, to [`busbar_contract::crypto::accept_section`].
    pub(crate) fn backend_section(&self) -> Option<&'static str> {
        self.3
    }

    /// The top-level sections the admitted planes require, as `(instance, section)` pairs, each
    /// once: a section is required of a document only when that document opens the instance
    /// (writes its section; LAW 7, no section, no plane).
    pub(crate) fn required_sections(&self) -> &[(&'static str, &'static str)] {
        &self.2
    }

    /// Whether `key` is a top-level section some admitted plane requires.
    pub(crate) fn is_required_section(&self, key: &str) -> Option<&'static str> {
        self.2
            .iter()
            .find(|(_, section)| *section == key)
            .map(|(_, section)| *section)
    }

    /// The registration pointers plane instance `instance` declares; none when it declares none.
    pub(crate) fn registration_paths(&self, instance: &str) -> &[String] {
        self.1.get(instance).map_or(&[], Vec::as_slice)
    }

    /// Every recognized plane instance's name.
    pub(crate) fn instances(&self) -> Vec<&'static str> {
        let mut names: Vec<_> = self.0.values().copied().collect();
        names.sort();
        names.dedup();
        names
    }

    /// The interned `(key, instance)` when `key` is an admitted plane's section key that no core
    /// section uses.
    pub(crate) fn entry(&self, key: &str) -> Option<(&'static str, &'static str)> {
        if is_core_key(key) {
            return None;
        }
        self.0
            .get_key_value(key)
            .map(|(key, instance)| (*key, *instance))
    }

    /// The section key of the plane whose instance name is `name`, when that key is another word:
    /// what a refusal of an instance name written where a key belongs points to.
    pub(crate) fn key_of_instance(&self, name: &str) -> Option<&'static str> {
        self.0
            .iter()
            .find(|(key, instance)| **instance == name && **key != name)
            .map(|(key, _)| *key)
    }

    /// The instance whose section `key` is, when no core section uses `key`.
    pub(crate) fn recognize(&self, key: &str) -> Option<&'static str> {
        self.entry(key).map(|(_, instance)| instance)
    }

    /// Rule 3's sentence, appended to the unknown-field refusal: the plane section keys, and for
    /// an instance name written as a key, the key its block belongs under.
    pub(crate) fn refusal(&self, key: &str) -> String {
        let names = if self.0.is_empty() {
            "(none)".to_owned()
        } else {
            self.0.keys().copied().collect::<Vec<_>>().join(", ")
        };
        let mut sentence = format!(
            "`{key}` is not a core section and no admitted plane answers to it; plane sections \
             are: {names}"
        );
        if let Some(term) = self.key_of_instance(key) {
            sentence.push_str(&format!(
                "; `{key}` is the instance name of the plane whose section is `{term}:`: write \
                 its block under `{term}:`"
            ));
        }
        sentence
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Rc<SectionNames>>> = const { RefCell::new(None) };
}

/// Run one synchronous document read with `names` as its recognizer.
pub(crate) fn scoped<T>(names: SectionNames, body: impl FnOnce() -> T) -> T {
    struct Reset(Option<Rc<SectionNames>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            CURRENT.with(|current| current.replace(self.0.take()));
        }
    }
    let _reset = Reset(CURRENT.with(|current| current.replace(Some(Rc::new(names)))));
    body()
}

pub(crate) fn current() -> Rc<SectionNames> {
    CURRENT.with(|current| current.borrow().clone().unwrap_or_default())
}

/// Captures the field list serde's derived reader names when it refuses an unknown key.
#[derive(Debug)]
struct Probe(Option<&'static [&'static str]>);

impl std::fmt::Display for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("core key probe")
    }
}

impl std::error::Error for Probe {}

impl serde::de::Error for Probe {
    fn custom<T: std::fmt::Display>(_: T) -> Self {
        Self(None)
    }

    fn unknown_field(_: &str, expected: &'static [&'static str]) -> Self {
        Self(Some(expected))
    }
}

/// Every top-level key of the authored `DeployCfg`, from its own typed definition.
pub fn core_keys() -> &'static BTreeSet<&'static str> {
    static KEYS: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let probe = serde::de::value::MapDeserializer::<_, Probe>::new(std::iter::once((
            "\u{1}busbar-core-key-probe",
            (),
        )));
        match DeployCfg::deserialize(probe) {
            Err(Probe(Some(fields))) => fields.iter().copied().collect(),
            _ => BTreeSet::new(),
        }
    })
}

/// Whether `key` is a core section's key: what the loader's `plane_sections` takes as
/// `is_core_key`.
#[must_use]
pub fn is_core_key(key: &str) -> bool {
    core_keys().contains(key)
}

/// The audiences of the recognized plane instances that serve HTTP routes: the settled
/// `<term>.routes.<id>.audience` of each (D6, CC-53: core reads an audience only there, never a
/// plane's own word), in instance-name then route order, each distinct resource once. `serves_http`
/// is the root reader's judgement of the instance's admitted routes (the loader's route records).
#[must_use]
pub fn plane_audiences(
    route_audiences: &super::min3::RouteAudiences,
    serves_http: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ((instance, _route), audience) in route_audiences {
        if serves_http(instance) && !out.iter().any(|seen| **seen == **audience) {
            out.push(audience.to_string());
        }
    }
    out
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests {
    use super::*;

    #[test]
    fn the_issuer_resources_are_the_http_instances_route_audiences() {
        let audiences = super::super::min3::RouteAudiences::from([
            (("decisions".into(), 1), "https://dec.example".into()),
            (("tools".into(), 1), "https://tools.example".into()),
            (("tools".into(), 2), "https://tools.example".into()),
            (("quiet".into(), 1), "https://quiet.example".into()),
        ]);
        assert_eq!(
            plane_audiences(&audiences, |instance| instance == "tools"),
            vec!["https://tools.example".to_owned()]
        );
        assert!(plane_audiences(&audiences, |_| false).is_empty());
        assert!(plane_audiences(&audiences, |instance| instance == "nobody").is_empty());
    }

    #[test]
    fn the_issuer_resources_include_each_route_audience_of_an_http_instance() {
        let routes = super::super::min3::RouteAudiences::from([
            (("models".into(), 2), "https://gw.example/alpha".into()),
            (("tools".into(), 1), "https://tools.example".into()),
            (("quiet".into(), 1), "https://quiet.example".into()),
        ]);
        assert_eq!(
            plane_audiences(&routes, |instance| instance != "quiet"),
            vec![
                "https://gw.example/alpha".to_owned(),
                "https://tools.example".to_owned()
            ]
        );
        assert_eq!(
            plane_audiences(&routes, |instance| instance == "tools"),
            vec!["https://tools.example".to_owned()]
        );
        assert!(plane_audiences(&routes, |_| false).is_empty());
    }

    #[test]
    fn the_issuer_resources_ignore_a_planes_own_canonical_uri() {
        // CC-53: a plane's `canonical_uri` is the plane's word; core protects only settled route audiences.
        let routes = super::super::min3::RouteAudiences::new();
        assert!(plane_audiences(&routes, |_| true).is_empty());
    }

    #[test]
    fn the_grammar_carries_which_instances_serve_http() {
        let grammar = Grammar::empty().with_http_instances(["tools".to_owned()]);
        assert!(grammar.serves_http("tools"));
        assert!(!grammar.serves_http("decisions"));
    }

    #[test]
    fn a_section_key_is_the_root_term_else_the_instance_name() {
        assert_eq!(section_key(Some("pools"), "models"), "pools");
        assert_eq!(section_key(None, "acme-plane"), "acme-plane");
        assert_eq!(
            section_key(Some("listen"), "models"),
            "models",
            "a term that is a core key is not taken"
        );
    }

    #[test]
    fn core_keys_come_from_the_typed_parse() {
        for key in ["listen", "providers", "hooks", "issuer", "groups"] {
            assert!(is_core_key(key), "{key}");
        }
        // ROOT-TERM-CUT: the 1.5.5 root keys of a plane are no core section any more; each is
        // a word of that plane's `pools:` block, so `pools` is free to be its root term.
        for key in ["models", "pools", "rate_card", "per_request_fee"] {
            assert!(!is_core_key(key), "{key}");
        }
        assert!(!is_core_key("plane-a"));
        assert!(!is_core_key("tools"));
    }
}
