// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
//! Read the original document, recognizing plane sections by admitted instance name.
//!
//! Core configuration fields are parsed directly by their current schema. A key that no core field
//! owns but an admitted plane instance is named by is that plane's section: its core-owned
//! `rate_card` and `fees` are lifted into core pricing keyed by instance name, its core-owned
//! `insecure_transport` is lifted for [`super::min3::parse_min3`], its `routes` and its section words
//! ([`PLANE_SECTION_CORE_WORDS`]) are lifted into core's view, and the remainder, each plane key in
//! its written order, is carried raw as the plane's bag. Any other key is refused (WP1-GAP-plane-sections r3). Reading the original event
//! stream preserves source locations and duplicate-field errors.

use std::fmt;

use serde::de::value::MapAccessDeserializer;
use serde::de::{DeserializeSeed, Deserializer, Error as _, IntoDeserializer, MapAccess, Visitor};
use serde::Deserialize;

use super::grammar::Grammar;
use super::DeployCfg;

use super::recognizer::SectionNames;

/// Everything the pre-pass pulled out of one document: the `#[serde(skip)]` carriers of
/// [`DeployCfg`], each at its `Default` (an omitted section) until its key is read.
#[derive(Default)]
pub(crate) struct Lifted {
    listen_explicit: bool,
    plane_rate_cards: super::PlaneRateCards,
    plane_fees: super::PlaneFeesMap,
    plane_expected_units: super::PlaneExpectedUnits,
    plane_insecure_transport: super::PlaneInsecureTransport,
    plane_routes: super::PlaneRoutes,
    /// Each plane section's top-level core words ([`PLANE_SECTION_CORE_WORDS`]), by instance.
    plane_reserved: super::PlaneReserved,
    /// Each registration's own `hooks:`, taken off at the registration pointers its plane declares.
    plane_registration_hooks: super::PlaneRegistrationHooks,
    /// Each recognized plane section, by instance name, minus the core words lifted off it.
    instance_sections: std::collections::BTreeMap<&'static str, busbar_contract::yaml::Value>,
    /// The plane sections the document wrote, in document order: what the read used (§3.8).
    sections: Vec<&'static str>,
    /// The required top-level sections ([`SectionNames::required_sections`]) the document wrote.
    required_seen: Vec<&'static str>,
    /// The crypto backend's root section ([`SectionNames::backend_section`]) as written, raw;
    /// `None` when the document has none (or the backend owns none).
    backend_section: Option<busbar_contract::yaml::Value>,
}

impl Lifted {
    fn install(self, deploy: &mut DeployCfg) {
        deploy.listen_explicit = self.listen_explicit;
        deploy.plane_rate_cards = self.plane_rate_cards;
        deploy.plane_fees = self.plane_fees;
        deploy.plane_expected_units = self.plane_expected_units;
        deploy.plane_insecure_transport = self.plane_insecure_transport;
        deploy.plane_routes = self.plane_routes;
        deploy.plane_reserved = self.plane_reserved;
        deploy.plane_registration_hooks = self.plane_registration_hooks;
        deploy.instance_sections = self.instance_sections;
        deploy.backend_section = self.backend_section;
    }
}

struct LiftedSeed<'a> {
    /// The written key (the plane's root term): what a refusal names.
    key: &'static str,
    /// The instance the section belongs to: what everything lifted is keyed by.
    instance: &'static str,
    /// The read's recognizer: where the instance's registrations sit, and every plane instance.
    names: &'a SectionNames,
    lifted: &'a mut Lifted,
}

impl<'de> DeserializeSeed<'de> for LiftedSeed<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        let (key, instance, lifted) = (self.key, self.instance, self.lifted);
        // The legacy plane registry is not consulted.
        let noun = crate::config_validate::deal::entry_noun(key);
        let mut section = plane_remainder_in(key, instance, noun, de, lifted)?;
        // A registration's own `hooks:` is core's (DESIGN-REVIEW M4): taken off at the pointers the
        // plane declares, so the plane never reads the word; `resolve` judges each reference.
        let paths = self.names.registration_paths(instance);
        if !paths.is_empty() {
            let pointers: Vec<&str> = paths.iter().map(String::as_str).collect();
            let attached = super::min3::lift_registration_hooks(
                key,
                &mut section,
                &pointers,
                &self.names.instances(),
            )
            .map_err(|refused| D::Error::custom(refused.join("; ")))?;
            if !attached.is_empty() {
                lifted.plane_registration_hooks.insert(instance, attached);
            }
        }
        lifted.instance_sections.insert(instance, section);
        Ok(())
    }
}

pub(crate) const PLANE_RATE_CARD_KEYS: [&str; 2] = ["rate_card", "fees"];

/// A plane section's core-owned transport acceptance (TRANSPORT-SECURITY-POLICY §4; AGREED
/// 2026-11-16: a plane instance takes `insecure_transport` from its own section). Lifted raw here,
/// judged by [`super::min3::parse_min3`] with every other kind's, and never part of the plane's bag.
pub(crate) const PLANE_INSECURE_TRANSPORT_KEY: &str = "insecure_transport";

/// A plane section's core-owned per-route keys (IF §12.11 `routes.<id>.auth_instances`, D6
/// `routes.<id>.audience`): lifted raw here, judged by [`super::min3::parse_min3`], never part of
/// the plane's bag.
pub const PLANE_ROUTES_KEY: &str = "routes";

/// A route's audience (D6 `<term>.routes.<id>.audience`, RFC 8707): the only place core reads an
/// audience from. Core knows no plane's own audience word; a plane's migrate states an older one
/// here (DESIGN-REFINE §17).
pub const PLANE_ROUTE_AUDIENCE_KEY: &str = "audience";

/// Every word core owns in a plane section: its rate card and fees, its transport acceptance and its
/// routes (each route's `auth_instances` and `audience`). None reaches the plane's bag, so a
/// plane's settled bag states none but a route audience its migrate adds; the migrator's
/// write-back of a settled plane block keeps them as the operator wrote them.
pub const PLANE_CORE_KEYS: [&str; 4] = [
    PLANE_RATE_CARD_KEYS[0],
    PLANE_RATE_CARD_KEYS[1],
    PLANE_INSECURE_TRANSPORT_KEY,
    PLANE_ROUTES_KEY,
];

/// RFC 8707 §2: a resource indicator (a route audience) is an absolute URI without a fragment; an
/// http(s) one names an authority. Anything else is an audience no token can name.
#[must_use]
pub fn is_resource_indicator(uri: &str) -> bool {
    let Some(rest) = uri
        .strip_prefix("https://")
        .or_else(|| uri.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    !authority.is_empty()
        && !uri.contains('#')
        && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// The first fee a plane's `fees:` states below zero, as `<name>: <rule> (got <value>)`: a fee is a whole
/// number of minor units, and a negative one would credit every unit, so it is refused naming the fee.
fn negative_fee(fees: &busbar_contract::yaml::Value) -> Option<String> {
    use busbar_contract::yaml::Value;
    let Value::Map(pairs) = fees else {
        return None;
    };
    pairs.iter().find_map(|(name, fee)| {
        let (Value::Text(name), Value::Integer(fee)) = (name, fee) else {
            return None;
        };
        let fee = i128::from(*fee);
        (fee < 0).then(|| {
            format!("{name}: a fee is a whole number of minor units, never negative (got {fee})")
        })
    })
}

/// SDK rc.2 (money ruling): a plane's `expected_units:`, `{<thing>: <count>}`: the operator's expectation per
/// request of each ledger thing, each a finite number at or above zero. `Err` is the refusal's tail, written
/// after the section key (`: ...` or `.<thing>: ...`). Whether each thing is one the plane declares is judged
/// when the plane opens (its describe is known there).
fn read_expected_units(
    expected: busbar_contract::yaml::Value,
) -> Result<std::collections::BTreeMap<String, f64>, String> {
    let read: std::collections::BTreeMap<String, f64> = busbar_contract::yaml::from_value(expected)
        .map_err(|e| format!(": a map of ledger things to counts: {e}"))?;
    if let Some((thing, value)) = read
        .iter()
        .find(|(_, value)| !value.is_finite() || **value < 0.0)
    {
        return Err(format!(
            ".{thing}: {value} is not a count (a finite number at or above zero)"
        ));
    }
    Ok(read)
}

/// A plane's `rate_card:`, each entry read under its lane: an entry the rate card cannot hold is
/// refused naming the lane it prices (`lane '<name>': ...`).
fn read_rate_card(
    rate_card: busbar_contract::yaml::Value,
) -> Result<std::collections::BTreeMap<String, super::RateEntryCfg>, String> {
    use busbar_contract::yaml::{from_value, Value};
    let Value::Map(lanes) = rate_card else {
        return from_value(rate_card).map_err(|e| e.to_string());
    };
    let mut sheet = std::collections::BTreeMap::new();
    for (lane, entry) in lanes {
        let lane: String = from_value(lane).map_err(|e| e.to_string())?;
        let entry = from_value(entry).map_err(|e| format!("lane '{lane}': {e}"))?;
        sheet.insert(lane, entry);
    }
    Ok(sheet)
}

fn plane_remainder_in<'de, D: Deserializer<'de>>(
    section_key: &'static str,
    plane: &str,
    noun: &str,
    de: D,
    lifted: &mut Lifted,
) -> Result<busbar_contract::yaml::Value, D::Error> {
    let [rate_card_key, fees_key] = PLANE_RATE_CARD_KEYS;
    let mut section = crate::config_validate::deal::read_section(de, section_key, noun)?;
    let mut map = busbar_contract::yaml::ValueExt::as_mapping_mut(&mut section);
    // Each core word leaves its place and the plane's keys keep their written order.
    let mut take = |key: &str| {
        let pairs = map.as_mut()?;
        let at = busbar_contract::yaml::Index::position(key, pairs)?;
        Some(pairs.remove(at).1)
    };
    let fail = |key: &str, e: busbar_contract::yaml::Error| {
        D::Error::custom(format!("{section_key}.{key}: {e}"))
    };
    if let Some(rate_card) = take(rate_card_key) {
        let rate_card = read_rate_card(rate_card)
            .map_err(|why| D::Error::custom(format!("{section_key}.{rate_card_key}: {why}")))?;
        lifted.plane_rate_cards.insert(plane.to_string(), rate_card);
    }
    if let Some(fees) = take(fees_key) {
        if let Some(why) = negative_fee(&fees) {
            // BUSBAR-3118 names a negative fee among its causes: the refusal carries the code.
            return Err(D::Error::custom(String::from(
                crate::diagnostics::coded::config_rate_card_invalid(format!(
                    "{section_key}.{fees_key}.{why}"
                )),
            )));
        }
        let f: super::PlaneFeesCfg =
            busbar_contract::yaml::from_value(fees).map_err(|e| fail(fees_key, e))?;
        let (per_request, per_session) = (f.per_request.into(), f.per_session.into());
        let fees = busbar_kernel_ledger::cost::PlaneFees {
            per_request,
            per_session,
        };
        lifted.plane_fees.insert(plane.to_string(), fees);
    }
    if let Some(expected) = take(busbar_contract::section::PLANE_EXPECTED_UNITS_KEY) {
        let key = busbar_contract::section::PLANE_EXPECTED_UNITS_KEY;
        let expected = read_expected_units(expected)
            .map_err(|why| D::Error::custom(format!("{section_key}.{key}{why}")))?;
        lifted
            .plane_expected_units
            .insert(plane.to_string(), expected);
    }
    if let Some(accept) = take(PLANE_INSECURE_TRANSPORT_KEY) {
        lifted
            .plane_insecure_transport
            .insert(plane.to_string(), accept);
    }
    if let Some(routes) = take(PLANE_ROUTES_KEY) {
        lifted.plane_routes.insert(plane.to_string(), routes);
    }
    // `usage_observations` was parsed and then never read: a setting that is accepted and does
    // nothing is refused (RULE PM-DECIDES-1124 item 12). The word stays reserved.
    if take(busbar_contract::section::USAGE_OBSERVATIONS_KEY).is_some() {
        let detail = format!(
            "{section_key}.{}: not supported in 1.6.0 and refused; remove the key; usage is \
             recorded by the ordinary metering path",
            busbar_contract::section::USAGE_OBSERVATIONS_KEY
        );
        return Err(D::Error::custom(String::from(
            crate::diagnostics::coded::config_reserved_key(detail),
        )));
    }
    let mut reserved = busbar_contract::yaml::Pairs::new();
    for word in section_core_words(section_key) {
        if let Some(value) = take(word) {
            reserved.push((word.into(), value));
        }
    }
    if !reserved.is_empty() {
        lifted.plane_reserved.insert(
            plane.to_string(),
            busbar_contract::yaml::Value::Map(reserved),
        );
    }
    Ok(section)
}

/// The words at the top of a plane block that core owns and reads itself whatever the plane
/// declares (`docs/configuration.md`, "Reserved at the top of every plane section" and "Reserved
/// settings Busbar owns"; ARCH-PLAN D1): the all-section `hooks` attach list, the
/// `upstream_credentials` default, the `usage_observations` accounting policy and the section's
/// `work` bounds. Lifted off the plane's bag into [`super::DeployCfg::plane_reserved`], beside the
/// rate card, fees, transport acceptance and routes, with the key each of the plane's member-set
/// paths names ([`section_core_words`]): a plane is handed none of them.
pub const PLANE_SECTION_CORE_WORDS: [&str; 4] = [
    busbar_contract::section::REGISTRATION_HOOKS_KEY,
    busbar_contract::section::UPSTREAM_CREDENTIALS_KEY,
    busbar_contract::section::USAGE_OBSERVATIONS_KEY,
    busbar_contract::section::RESERVED_WORK_KEY,
];

/// The member-set paths (`D_GROUP_PATH`) the admitted plane whose block is written under
/// `section_key` declares: its row's, found by its root term, else by its instance name. None for a
/// block no admitted plane declares: such a block has no member sets.
#[must_use]
pub fn declared_set_paths(section_key: &str) -> &'static [&'static str] {
    use crate::plane_driver::registry::{plane_decl_for, plane_decl_for_config_section};
    plane_decl_for_config_section(section_key)
        .or_else(|| plane_decl_for(section_key))
        .map_or(&[], |decl| decl.member_set_paths)
}

/// Whether the plane whose block is written under `section_key` declares its member sets at the
/// block's top (`/*`): every top-level entry there that writes `members` is a member set, so core
/// holds only its section words at that level and a member set may take the word of a member-set
/// setting (`tier`, `work`, `breaker`, ...) as its name.
#[must_use]
pub fn sets_at_block_top(section_key: &str) -> bool {
    declared_set_paths(section_key).contains(&"/*")
}

/// The keys of the block written under `section_key` that its plane declared for its member sets:
/// the key of each `/<key>/*` set path ([`busbar_contract::section::declared_path_key`]). A key is
/// core's in that block because the plane declared it there, never because core spells it.
#[must_use]
pub fn declared_set_keys(section_key: &str) -> Vec<&'static str> {
    declared_set_paths(section_key)
        .iter()
        .copied()
        .filter_map(busbar_contract::section::declared_path_key)
        .collect()
}

/// The top-level words core owns in the block written under `section_key`: the section words and
/// [`PLANE_SECTION_CORE_WORDS`] with the plane's declared member-set keys ([`declared_set_keys`]).
/// A plane whose member sets sit at its block's top ([`sets_at_block_top`]) has only the three
/// section words core's there, as the validator's deal reads it.
#[must_use]
pub fn section_core_words(section_key: &str) -> Vec<&'static str> {
    if sets_at_block_top(section_key) {
        return busbar_contract::section::RESERVED_SECTION_KEYS.to_vec();
    }
    let [hooks, credentials, observations, work] = PLANE_SECTION_CORE_WORDS;
    let mut words = vec![hooks, credentials, observations];
    words.extend(declared_set_keys(section_key));
    words.push(work);
    words
}

/// The block a plane is handed: `section` (core's view of it) less every word of
/// [`section_core_words`], each plane key in its written order.
#[must_use]
pub fn plane_bag(
    section_key: &str,
    section: &busbar_contract::yaml::Value,
) -> busbar_contract::yaml::Value {
    let mut bag = section.clone();
    if let Some(pairs) = busbar_contract::yaml::ValueExt::as_mapping_mut(&mut bag) {
        let words = section_core_words(section_key);
        pairs.retain(|(key, _)| {
            !matches!(busbar_contract::yaml::ValueExt::as_str(key), Some(key) if words.contains(&key))
        });
    }
    bag
}

enum KeyOutcome<V, S> {
    Forward(V),
    Lift(S),
    /// The crypto backend's own root section: read raw, never by core.
    Backend(S),
}

struct KeySeed<'a, S> {
    inner: S,
    names: &'a SectionNames,
    listen_explicit: &'a mut bool,
    /// The required sections the document wrote, as each key is read.
    required_seen: &'a mut Vec<&'static str>,
    /// The recognized `(key, instance)`.
    lifted: &'a mut Option<(&'static str, &'static str)>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for KeySeed<'_, S> {
    type Value = KeyOutcome<S::Value, S>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_str(self)
    }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for KeySeed<'_, S> {
    type Value = KeyOutcome<S::Value, S>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("field identifier")
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if let Some(required) = self.names.is_required_section(v) {
            self.required_seen.push(required);
        }
        if self.names.backend_section() == Some(v) && !super::recognizer::is_core_key(v) {
            return Ok(KeyOutcome::Backend(self.inner));
        }
        if v == "upstreams" {
            return Err(E::custom("unknown field `upstreams`: move each entry's dial settings into the registration that uses it, under that plane's declared registration path"));
        }
        if let Some(entry) = self.names.entry(v) {
            *self.lifted = Some(entry);
            return Ok(KeyOutcome::Lift(self.inner));
        }
        if v == "listen" {
            *self.listen_explicit = true;
        }
        let names = self.names;
        self.inner
            .deserialize(v.into_deserializer())
            .map(KeyOutcome::Forward)
            .map_err(|error: E| {
                // Rule 3: only a key core's own parse refuses reaches here.
                if super::recognizer::is_core_key(v) {
                    error
                } else {
                    // The reader's own error already ends with its position; the refusal this
                    // returns gets the position once, from the reader, so drop the inner one.
                    let text = error.to_string();
                    let text = text
                        .rsplit_once(" at line ")
                        .filter(|(_, at)| {
                            at.split(", column ")
                                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                        })
                        .map_or(text.as_str(), |(head, _)| head);
                    E::custom(format!("{text}. {}", names.refusal(v)))
                }
            })
    }

    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        match std::str::from_utf8(v) {
            Ok(s) => self.visit_str(s),
            Err(_) => Err(E::invalid_value(serde::de::Unexpected::Bytes(v), &self)),
        }
    }
}

struct LiftingMap<'a, M> {
    inner: M,
    names: &'a SectionNames,
    lifted: &'a mut Lifted,
    seen_lifted: Vec<&'static str>,
}

impl<'de, M: MapAccess<'de>> MapAccess<'de> for LiftingMap<'_, M> {
    type Error = M::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let mut seed = seed;
        loop {
            let mut lifted = None;
            let outcome = self.inner.next_key_seed(KeySeed {
                inner: seed,
                names: self.names,
                listen_explicit: &mut self.lifted.listen_explicit,
                required_seen: &mut self.lifted.required_seen,
                lifted: &mut lifted,
            })?;
            match outcome {
                None => return Ok(None),
                Some(KeyOutcome::Forward(v)) => return Ok(Some(v)),
                Some(KeyOutcome::Lift(returned)) => {
                    let (key, instance) = lifted.expect("a lifted key always names itself");
                    if self.seen_lifted.contains(&instance) {
                        return Err(Self::Error::duplicate_field(key));
                    }
                    self.seen_lifted.push(instance);
                    self.lifted.sections.push(instance);
                    self.inner.next_value_seed(LiftedSeed {
                        key,
                        instance,
                        names: self.names,
                        lifted: &mut *self.lifted,
                    })?;
                    seed = returned;
                }
                Some(KeyOutcome::Backend(returned)) => {
                    let key = self
                        .names
                        .backend_section()
                        .expect("a backend key is the backend's section");
                    if self.seen_lifted.contains(&key) {
                        return Err(Self::Error::duplicate_field(key));
                    }
                    self.seen_lifted.push(key);
                    self.lifted.backend_section = self.inner.next_value_seed(RawBlock)?;
                    seed = returned;
                }
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.next_value_seed(seed)
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

/// A block read raw, as written: `None` when it is explicitly null.
struct RawBlock;

impl<'de> DeserializeSeed<'de> for RawBlock {
    type Value = Option<busbar_contract::yaml::Value>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        busbar_contract::yaml::untyped_option(de)
    }
}

struct SplitDocument(DeployCfg, Vec<&'static str>);

/// The document body as its fields declare it, read under whatever source context encloses it.
struct Body(DeployCfg);

impl<'de> Deserialize<'de> for Body {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        // Every reader of a document comes here: an old `advanced` key that moved lands at its
        // own section before anything reads the document.
        DeployCfg::deserialize(de).map(|mut deploy| {
            deploy.carry_moved();
            Body(deploy)
        })
    }
}

/// A `DeployCfg` decoded through serde with no grammar given: canonical references only, and its
/// grammar stays [`GrammarField::Unbound`](super::grammar::GrammarField), which refuses wherever
/// a grammar is needed. Every configuration reader reads through [`deploy_from_deserializer`] instead, under the
/// grammar of its own read; nothing reads the live secret axis to parse a document.
impl<'de> Deserialize<'de> for DeployCfg {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let none = busbar_contract::secret_ref::Sugars::default();
        busbar_contract::secret_ref::context::deserialize::<Body, _>(de, &none).map(|body| body.0)
    }
}

impl<'de> Deserialize<'de> for SplitDocument {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_map(DocumentVisitor)
    }
}

struct DocumentVisitor;

impl<'de> Visitor<'de> for DocumentVisitor {
    type Value = SplitDocument;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a busbar configuration document")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
        let names = super::recognizer::current();
        let (Body(mut deploy), mut lifted) = read_document::<_, Body>(map, &names)?;
        let sections = std::mem::take(&mut lifted.sections);
        lifted.install(&mut deploy);
        Ok(SplitDocument(deploy, sections))
    }
}

fn read_document<'de, M: MapAccess<'de>, T: Deserialize<'de>>(
    map: M,
    names: &SectionNames,
) -> Result<(T, Lifted), M::Error> {
    let mut lifted = Lifted::default();
    let deploy = T::deserialize(MapAccessDeserializer::new(LiftingMap {
        inner: map,
        names,
        lifted: &mut lifted,
        seen_lifted: Vec::new(),
    }))?;
    // A section a plane this document opens requires (its describe's D_REQUIRES_SECTION, the row's
    // `required_config_sections`) that the document omits is refused with the grammar's own
    // missing-field text: 1.5.5's bytes for `providers`. A plane is opened only by its own section
    // (LAW 7: no section, no plane), so a linked plane the document never writes requires nothing,
    // and a section no opened plane requires may be omitted.
    if let Some(missing) = (names.required_sections().iter().copied())
        .find(|(instance, section)| {
            lifted.sections.contains(instance) && !lifted.required_seen.contains(section)
        })
        .map(|(_, section)| section)
    {
        return Err(M::Error::missing_field(missing));
    }
    Ok((deploy, lifted))
}

/// A key busbar reserves or has retired: its path from the document root, and why it is refused.
/// The table is read before the typed parse, so a refusal names the key and its reason with a
/// coded error instead of the generic unknown-field text. It adds no schema field (DES-359 r3 L10).
pub(crate) struct ReservedKey {
    pub(crate) path: &'static [&'static str],
    pub(crate) reason: &'static str,
}

pub(crate) const RESERVED_KEYS: &[ReservedKey] = &[
    ReservedKey {
        path: &["plugins", "trust", "operator"],
        reason: "reserved; 1.6.0 operator plugins must be first-party signed (Q13)",
    },
    ReservedKey {
        path: &["auth", "tickets"],
        reason: "not a setting; the bounds on unused one-time tokens are \
                 auth.one_time_tokens.max_unused_per_key and auth.one_time_tokens.max_unused_per_node",
    },
];

/// The coded refusal for the first reserved key `document` writes, if any.
pub(crate) fn reserved_key_refusal(document: &busbar_contract::yaml::Value) -> Option<String> {
    use busbar_contract::yaml::ValueExt as _;
    RESERVED_KEYS.iter().find_map(|reserved| {
        reserved
            .path
            .iter()
            .try_fold(document, |value, key| value.get(*key))?;
        let detail = format!("{}: {}", reserved.path.join("."), reserved.reason);
        Some(crate::diagnostics::coded::config_reserved_key(detail).into())
    })
}

fn reserved_key_error(
    document: &busbar_contract::yaml::Value,
) -> Result<(), busbar_contract::yaml::Error> {
    match reserved_key_refusal(document) {
        Some(refusal) => Err(<busbar_contract::yaml::Error as serde::de::Error>::custom(
            refusal,
        )),
        None => Ok(()),
    }
}

/// Read a deployment document under `grammar`: the grammar of this read (§3.4).
pub fn deploy_from_yaml_str(
    text: &str,
    grammar: &Grammar,
) -> Result<DeployCfg, busbar_contract::yaml::Error> {
    // A document the plain reader cannot read is left to the typed reader's own error.
    if let Ok(document) = busbar_contract::yaml::from_str::<busbar_contract::yaml::Value>(text) {
        reserved_key_error(&document)?;
    }
    busbar_contract::yaml::with_deserializer(text, |d| deploy_from_deserializer(d, grammar))
}

/// THE ONE DOCUMENT READER: the deployment document under `grammar`, which the result carries, so
/// every later check of it reads the same shorthand. A shorthand no module of `grammar` declares
/// is refused (an empty grammar accepts canonical references only).
pub fn deploy_from_deserializer<'de, D: Deserializer<'de>>(
    de: D,
    grammar: &Grammar,
) -> Result<DeployCfg, D::Error> {
    // Bind the opaque named secret definitions before any typed SecretRef is parsed. The
    // untyped reader rejects duplicate keys, including duplicate instance definitions.
    let bound;
    let words = busbar_contract::secret_ref::context::UsedWords::default();
    let (SplitDocument(mut deploy, sections), grammar) = if !grammar.secret_binding_required() {
        (
            super::recognizer::scoped(SectionNames::of(grammar), || {
                busbar_contract::secret_ref::context::deserialize_recording::<SplitDocument, _>(
                    de,
                    &grammar.sugars,
                    &words,
                )
            })?,
            grammar,
        )
    } else {
        use busbar_contract::yaml::ValueExt as _;
        let document = busbar_contract::yaml::untyped(de)?;
        let secrets = match document.get("secrets") {
            Some(value) => busbar_contract::yaml::from_value::<
                std::collections::BTreeMap<String, super::SecretModuleCfg>,
            >(value.clone())
            .map_err(D::Error::custom)?,
            None => std::collections::BTreeMap::new(),
        };
        bound = grammar
            .bind_secret_instances(&secrets)
            .map_err(D::Error::custom)?;
        // The typed pass over the read tree tracks its own path, so a refusal names its node as
        // the read of the text does (`identity-providers.<name>: ...`).
        let parsed = super::recognizer::scoped(SectionNames::of(&bound), || {
            busbar_contract::yaml::with_value_deserializer(document, |de| {
                busbar_contract::secret_ref::context::deserialize_recording::<SplitDocument, _>(
                    de,
                    &bound.sugars,
                    &words,
                )
            })
        })
        .map_err(D::Error::custom)?;
        (parsed, &bound)
    };
    // What this read used of its grammar, recorded by the parse itself (§3.8): the grammar pin
    // compares exactly these items.
    let mut used = super::grammar::Used::default();
    used.absorb(words);
    used.sections = sections.into_iter().map(str::to_owned).collect();
    if !used.sections.is_empty() {
        // A plane section's `${VAR}` fills read through the fill role (`filled::plane_bound`).
        used.roles
            .insert(busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_FILL.to_owned());
    }
    deploy.grammar = super::grammar::GrammarField::bound_used(grammar.clone(), used);
    Ok(deploy)
}

pub fn deploy_from_yaml_value(
    value: busbar_contract::yaml::Value,
    grammar: &Grammar,
) -> Result<DeployCfg, busbar_contract::yaml::Error> {
    reserved_key_error(&value)?;
    deploy_from_deserializer(busbar_contract::yaml::deserializer(value), grammar)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/recognizer_tests.rs"]
mod recognizer_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/plane_remainder_tests.rs"]
mod plane_remainder_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/document_metadata_tests.rs"]
mod document_metadata_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/prepass_tests.rs"]
mod source_declarations_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/reserved_key_tests.rs"]
mod reserved_key_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/registration_hooks_read.rs"]
mod registration_hooks_read;
