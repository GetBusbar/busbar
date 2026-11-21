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

/// The top-level key of a plane instance's section: the root term the plane states, else its
/// instance name. A term that is a core section's key yields the instance name (a plane cannot take
/// a core key; ROOT-TERM-CUT: `pools` is no core key, so it is the llm plane's root term).
#[must_use]
pub fn section_key<'a>(root_term: Option<&'a str>, instance: &'a str) -> &'a str {
    root_term
        .filter(|term| !is_core_key(term))
        .unwrap_or(instance)
}

/// The admitted plane sections one read recognizes: each top-level key, with the instance it is
/// the section of; and each instance's declared registration pointers ([`Grammar::registration_paths_of`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SectionNames(
    BTreeMap<&'static str, &'static str>,
    BTreeMap<&'static str, Vec<String>>,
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
                .map(|item| {
                    let paths = grammar.registration_paths_of(&item.name).to_vec();
                    (intern(&item.name), paths)
                })
                .filter(|(_, paths)| !paths.is_empty())
                .collect(),
        )
    }

    /// The registration pointers plane instance `instance` declares; none when it declares none.
    pub(crate) fn registration_paths(&self, instance: &str) -> &[String] {
        self.1.get(instance).map_or(&[], Vec::as_slice)
    }

    /// Every recognized plane instance's name.
    pub(crate) fn instances(&self) -> Vec<&'static str> {
        let mut names: Vec<_> = self.0.values().copied().collect();
        names.sort_unstable();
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

/// The audiences of the recognized plane instances that serve HTTP routes: each section's
/// `canonical_uri` and each route audience its block binds (`<term>.routes.<id>.audience`, D6, read
/// by `config::min3`), in instance-name order, each resource once. `serves_http` is the root
/// reader's judgement of the instance's admitted routes (the loader's route records); an instance
/// that states neither has no audience to protect.
#[must_use]
pub fn plane_audiences(
    sections: &std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    routes: &super::min3::RouteAudiences,
    serves_http: impl Fn(&str) -> bool,
) -> Vec<String> {
    use busbar_contract::yaml::ValueExt as _;
    let mut instances: BTreeSet<&str> = sections.keys().copied().collect();
    instances.extend(routes.keys().map(|(instance, _)| &**instance));
    let mut audiences: Vec<String> = Vec::new();
    for instance in instances
        .into_iter()
        .filter(|instance| serves_http(instance))
    {
        let written = sections
            .get(instance)
            .and_then(|section| section.get("canonical_uri")?.as_str());
        let bound = routes
            .iter()
            .filter(|((owner, _), _)| **owner == *instance)
            .map(|(_, audience)| &**audience);
        for audience in written.into_iter().chain(bound) {
            if !audiences.iter().any(|known| known == audience) {
                audiences.push(audience.to_owned());
            }
        }
    }
    audiences
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_issuer_resources_are_the_http_instances_route_audiences() {
        let sections = std::collections::BTreeMap::from([
            (
                "decisions",
                busbar_contract::yaml::from_str("canonical_uri: https://dec.example\n").unwrap(),
            ),
            (
                "mcp",
                busbar_contract::yaml::from_str("canonical_uri: https://tools.example\n").unwrap(),
            ),
            (
                "quiet",
                busbar_contract::yaml::from_str("greeting: hi\n").unwrap(),
            ),
        ]);
        let none = super::super::min3::RouteAudiences::new();
        assert_eq!(
            plane_audiences(&sections, &none, |instance| instance == "mcp"),
            vec!["https://tools.example".to_owned()]
        );
        assert!(plane_audiences(&sections, &none, |_| false).is_empty());
        assert!(plane_audiences(&sections, &none, |instance| instance == "quiet").is_empty());
    }

    #[test]
    fn the_issuer_resources_include_each_route_audience_of_an_http_instance() {
        let sections = std::collections::BTreeMap::from([
            (
                "llm",
                busbar_contract::yaml::from_str("greeting: hi\n").unwrap(),
            ),
            (
                "mcp",
                busbar_contract::yaml::from_str("canonical_uri: https://tools.example\n").unwrap(),
            ),
        ]);
        let routes = super::super::min3::RouteAudiences::from([
            (("llm".into(), 2), "https://gw.example/llm".into()),
            (("mcp".into(), 1), "https://tools.example".into()),
            (("quiet".into(), 1), "https://quiet.example".into()),
        ]);
        // A route audience is a resource of its instance; one the section already states is listed once.
        assert_eq!(
            plane_audiences(&sections, &routes, |instance| instance != "quiet"),
            vec![
                "https://gw.example/llm".to_owned(),
                "https://tools.example".to_owned()
            ]
        );
        // An instance that serves no HTTP route protects nothing, its route audiences included.
        assert_eq!(
            plane_audiences(&sections, &routes, |instance| instance == "mcp"),
            vec!["https://tools.example".to_owned()]
        );
        assert!(plane_audiences(&sections, &routes, |_| false).is_empty());
    }

    #[test]
    fn the_issuer_resources_ignore_a_planes_own_canonical_uri() {
        // CC-53: a plane's `canonical_uri` is the plane's word; core protects only settled route audiences.
        let sections = std::collections::BTreeMap::from([(
            "mcp",
            busbar_contract::yaml::from_str("canonical_uri: https://tools.example\n").unwrap(),
        )]);
        let routes = super::super::min3::RouteAudiences::new();
        assert!(plane_audiences(&sections, &routes, |_| true).is_empty());
    }

    #[test]
    fn the_grammar_carries_which_instances_serve_http() {
        let grammar = Grammar::empty().with_http_instances(["mcp".to_owned()]);
        assert!(grammar.serves_http("mcp"));
        assert!(!grammar.serves_http("decisions"));
    }

    #[test]
    fn a_section_key_is_the_root_term_else_the_instance_name() {
        assert_eq!(section_key(Some("tools"), "mcp"), "tools");
        assert_eq!(section_key(None, "acme-plane"), "acme-plane");
        assert_eq!(
            section_key(Some("listen"), "llm"),
            "llm",
            "a term that is a core key is not taken"
        );
    }

    #[test]
    fn core_keys_come_from_the_typed_parse() {
        for key in ["listen", "providers", "hooks", "oauth_as", "groups"] {
            assert!(is_core_key(key), "{key}");
        }
        // ROOT-TERM-CUT: the 1.5.5 root keys of the llm plane are no core section any more; each is
        // a word of that plane's `pools:` block, so `pools` is free to be its root term.
        for key in ["models", "pools", "rate_card", "per_request_fee"] {
            assert!(!is_core_key(key), "{key}");
        }
        assert!(!is_core_key("mcp"));
        assert!(!is_core_key("tools"));
    }
}
