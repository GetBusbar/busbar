// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::plugin::Kind;
use busbar_contract::yaml::{self, MappingExt as _, ValueExt as _};
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use busbar_contract::member_set::SET_MEMBERS_KEY;

pub(crate) const RESERVED_SUB_KEYS: [&str; 8] = [
    "breaker",
    "on_exhausted",
    "gates",
    "affinity",
    "tier",
    "repeatable",
    "work",
    busbar_contract::section::ENTRY_TIMEOUT_KEY,
];

/// Whether `key` is one of core's reserved words in every plane block, whatever the plane
/// declares. A plane's member-set key is reserved only in that plane's block ([`is_reserved_in`]).
#[must_use]
pub fn is_reserved(key: &str) -> bool {
    RESERVED_SUB_KEYS.contains(&key)
        || busbar_contract::section::RESERVED_SECTION_KEYS.contains(&key)
        || crate::config::prepass::PLANE_RATE_CARD_KEYS.contains(&key)
}

/// Whether a depth-1 entry of the block written under `section` may not take the name `key`: one of
/// core's reserved words, or a member-set key the block's plane declared
/// ([`crate::config::prepass::declared_set_keys`]). A plane that declares its member sets at its
/// block's top (`docs/configuration.md`, "Reserved names";
/// [`crate::config::prepass::sets_at_block_top`]) has only the words core holds at the block's top
/// refused there, and a member set may take the word of a member-set setting (`tier`, `work`,
/// `breaker`, ...) as its name, as a 1.5.5 member set could.
#[must_use]
fn is_reserved_in(section: &str, key: &str) -> bool {
    if crate::config::prepass::sets_at_block_top(section) {
        crate::config::prepass::section_core_words(section).contains(&key)
            || crate::config::prepass::PLANE_RATE_CARD_KEYS.contains(&key)
    } else {
        is_reserved(key) || crate::config::prepass::declared_set_keys(section).contains(&key)
    }
}

/// What a depth-1 entry of the block written under `section` is called in a refusal: in the block
/// of a plane that declares its member sets at its top, one member set, in that plane's own word
/// for one (`noun.member_set`); else an entry.
#[must_use]
pub fn entry_noun(section: &'static str) -> &'static str {
    use crate::plane_driver::registry::{plane_decl_for, plane_decl_for_config_section};
    if !crate::config::prepass::sets_at_block_top(section) {
        return "entry";
    }
    plane_decl_for_config_section(section)
        .or_else(|| plane_decl_for(section))
        .map_or("entry", |decl| decl.words.set)
}

/// The shape a reserved knob's value has, as the kernel reads it.
#[derive(Debug, Clone, Copy)]
enum Shape {
    /// A list (`hooks`, `gates`, `repeatable`).
    List,
    /// A scalar (`upstream_credentials`: `own`|`passthrough`; `tier`; an entry's `timeout`).
    Scalar,
    /// A map of these keys (`on_exhausted` may also be a word, `reject`; a word is never a map). A
    /// key ending in `*` stands for every key it is a prefix of.
    Fields(&'static [&'static str]),
    /// A map whose every value is a map (the member-set sub-key: name → member set; `rate_card`:
    /// lane → entry).
    MapOfMaps,
    /// `usage_observations`: member → policy, as `busbar_contract::section::usage_observation_policies`
    /// reads it.
    Observations,
}

/// Whether `key` is one of `keys`, a `*`-ended key standing for every key it is a prefix of.
fn field_of(keys: &[&str], key: &str) -> bool {
    keys.iter().any(|k| match k.strip_suffix('*') {
        Some(prefix) => key.starts_with(prefix),
        None => *k == key,
    })
}

fn shape(key: &str) -> Option<Shape> {
    use busbar_contract::section::{
        ENTRY_TIMEOUT_KEY, RESERVED_SECTION_KEYS, RESERVED_WORK_KEY, UPSTREAM_CREDENTIALS_KEY,
        USAGE_OBSERVATIONS_KEY, WORK_MAX_LIVE_KEY, WORK_RETAIN_S_KEY,
    };
    let [rate_card, fees] = crate::config::prepass::PLANE_RATE_CARD_KEYS;
    Some(match key {
        UPSTREAM_CREDENTIALS_KEY | "tier" | ENTRY_TIMEOUT_KEY => Shape::Scalar,
        USAGE_OBSERVATIONS_KEY => Shape::Observations,

        k if RESERVED_SECTION_KEYS.contains(&k) => Shape::List,
        "gates" | "repeatable" => Shape::List,
        "breaker" => Shape::Fields(&["base_cooldown_secs", "max_cooldown_secs", "trip"]),
        // The fallback names another member set by the declaring plane's own set noun.
        "on_exhausted" => Shape::Fields(&["fallback_*", "queue"]),
        "affinity" => Shape::Fields(&["mode", "header_name"]),
        RESERVED_WORK_KEY => Shape::Fields(&[WORK_MAX_LIVE_KEY, WORK_RETAIN_S_KEY]),
        k if k == fees => Shape::Fields(&["per_request", "per_session"]),
        // SDK rc.2: `{<thing>: <count>}`, any thing name the plane ledgers.
        busbar_contract::section::PLANE_EXPECTED_UNITS_KEY => Shape::Fields(&["*"]),
        k if k == rate_card => Shape::MapOfMaps,
        _ => return None,
    })
}

#[must_use]
pub fn names_an_entry(key: &str, value: &yaml::Value) -> bool {
    judged_names_an_entry(shape(key), value)
}

/// [`names_an_entry`] for a key of the block written under `section`: a member-set key the block's
/// plane declared there ([`crate::config::prepass::declared_set_keys`]) holds named member sets, a
/// map whose every value is a map.
#[must_use]
pub fn names_an_entry_in(section: &str, key: &str, value: &yaml::Value) -> bool {
    if crate::config::prepass::declared_set_keys(section).contains(&key) {
        return judged_names_an_entry(Some(Shape::MapOfMaps), value);
    }
    names_an_entry(key, value)
}

/// Whether `value`, written where a knob of `shape` is read, is instead an entry's body.
fn judged_names_an_entry(shape: Option<Shape>, value: &yaml::Value) -> bool {
    use yaml::Value as Y;
    let Some(map) = value.as_mapping() else {
        return false;
    };
    match shape {
        None => false,
        Some(Shape::List | Shape::Scalar) => true,
        Some(Shape::Fields(keys)) => map
            .keys()
            .any(|k| k.as_str().is_none_or(|k| !field_of(keys, k))),
        Some(Shape::MapOfMaps) => map.values().any(|v| !matches!(v, Y::Map(_) | Y::Null)),
        Some(Shape::Observations) => {
            busbar_contract::section::usage_observation_policies(value.clone()).is_err()
        }
    }
}

pub fn read_section<'de, D: Deserializer<'de>>(
    de: D,
    section: &str,
    noun: &str,
) -> Result<yaml::Value, D::Error> {
    Read::Section { section, noun }.deserialize(de)
}

/// How [`read_section`] reads a node: the section itself, entry by entry; or one depth-1 entry,
/// named after a reserved key, judged once read.
#[derive(Clone, Copy)]
enum Read<'a> {
    Section {
        section: &'a str,
        noun: &'a str,
    },
    Entry {
        section: &'a str,
        noun: &'a str,
        name: &'a str,
    },
}

impl Read<'_> {
    fn done<E: de::Error>(self, value: yaml::Value) -> Result<yaml::Value, E> {
        match self {
            Read::Entry {
                section,
                noun,
                name,
            } if names_an_entry_in(section, name, &value) => Err(E::custom(
                busbar_contract::section::reserved_name_refusal(section, noun, name),
            )),
            _ => Ok(value),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Read<'_> {
    type Value = yaml::Value;
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Read<'_> {
    type Value = yaml::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any YAML value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let Read::Section { section, noun } = self else {
            let read = yaml::untyped_map(map)?;
            return self.done(read);
        };

        let mut out = yaml::Pairs::new();
        while let Some(key) = map.next_key::<yaml::Value>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(duplicate_entry(&key)));
            }
            let value = match key.as_str().filter(|k| is_reserved_in(section, k)) {
                Some(name) => map.next_value_seed(Read::Entry {
                    section,
                    noun,
                    name,
                })?,
                None => map.next_value()?,
            };
            out.insert_key(key, value);
        }
        Ok(yaml::Value::Map(out))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        let read = yaml::untyped_seq(seq)?;
        self.done(read)
    }

    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        let read = yaml::untyped(de::value::EnumAccessDeserializer::new(data))?;
        self.done(read)
    }

    fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        let read = yaml::untyped(de)?;
        self.done(read)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.done(yaml::Value::Bool(v))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.done(yaml::Value::from(v))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.done(yaml::Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.done(yaml::Value::Float(v))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.done(yaml::Value::Text(v.to_owned()))
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.done(yaml::Value::Text(v))
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.done(yaml::Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.done(yaml::Value::Null)
    }
}

fn duplicate_entry(key: &yaml::Value) -> String {
    use yaml::Value as Y;
    match key {
        Y::Null => "duplicate entry with null key".to_owned(),
        Y::Bool(b) => format!("duplicate entry with key `{b}`"),
        Y::Integer(n) => format!("duplicate entry with key {}", i128::from(*n)),
        Y::Float(n) => format!("duplicate entry with key {n:?}"),
        Y::Text(s) => format!("duplicate entry with key {s:?}"),
        _ => "duplicate entry in YAML map".to_owned(),
    }
}

/// The operator's document: its value and the text its positions are read off.
#[derive(Debug, Clone)]
pub struct Document {
    text: String,
    value: Value,
}

/// Who a section is dealt to.
#[derive(Debug, Clone, Copy)]
pub enum Seat<'a> {
    /// A plugin of the kind whose verbs each plugin declares, by the verbs it states.
    Verbs(&'a [String]),
    /// A plugin instance of a kind with a root key, by the name config gives it.
    Instance(Kind, &'a str),
}

impl<'a> Seat<'a> {
    #[must_use]
    pub fn of(kind: Kind, verbs: &'a [String], instance: &'a str) -> Self {
        match kind.verb() {
            busbar_contract::plugin::Verb::Declared => Seat::Verbs(verbs),
            busbar_contract::plugin::Verb::Root(_) => Seat::Instance(kind, instance),
        }
    }
}

/// One plugin's section.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    /// Where it sits in the operator's file: one path per root key it was dealt from.
    pub at: Vec<Vec<String>>,

    /// The blob that crosses, encoded and held in guarded custody: `{verb: section}` for every
    /// stated verb the document writes, reserved sub-keys stripped and bound to the filled-value
    /// ledger ([`crate::config::filled::plane_bound`]); an instance's own `settings`, as written.
    pub settings: busbar_contract::Secret<Vec<u8>>,
    /// The reserved sub-keys read off, each at its path, for the kernel.
    pub reserved: Vec<(Vec<String>, Value)>,
}

/// A line and column in the operator's file, 1-based as 1.5.5 printed them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl Document {
    pub fn parse(text: String) -> Result<Self, yaml::Error> {
        let value = yaml::from_str(&text)?;
        Ok(Self { text, value })
    }

    #[must_use]
    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn value_mut(&mut self) -> &mut Value {
        &mut self.value
    }

    /// Deal one seat's section out of the document, encoded for the kind boundary. `None` when
    /// the document writes nothing for the seat; an error when a plane's sections cannot be bound
    /// or encoded, which refuses rather than lending a partial blob.
    pub fn deal(&self, seat: Seat<'_>) -> Result<Option<Section>, String> {
        let (at, settings, reserved) = match seat {
            Seat::Verbs(verbs) => {
                let mut at = Vec::new();
                let mut reserved = Vec::new();
                let mut settings = Value::Object(Map::new());
                for verb in verbs {
                    let Some(v) = self.value.get(verb).filter(|v| !v.is_null()) else {
                        continue;
                    };
                    let stripped = strip(verb, v.clone(), &mut reserved);
                    settings[verb.as_str()] = stripped;
                    at.push(vec![verb.clone()]);
                }
                if at.is_empty() {
                    return Ok(None);
                }
                let settings = crate::config::filled::plane_bound(&[], settings)?;
                (at, settings, reserved)
            }
            Seat::Instance(kind, instance) => {
                let Some(key) = kind.root_key() else {
                    return Ok(None);
                };
                let entry = match kind {
                    Kind::Transport | Kind::Plane => return Ok(None),
                    Kind::Store => vec![key],
                    _ => vec![key, instance],
                };
                let Some(at) = self.walk(&entry) else {
                    return Ok(None);
                };
                let (path, settings) = match at.get("settings") {
                    Some(s) => ([&entry[..], &["settings"][..]].concat(), s.clone()),
                    None => (entry, Value::Object(Map::new())),
                };
                (
                    vec![path.into_iter().map(str::to_owned).collect()],
                    settings,
                    Vec::new(),
                )
            }
        };
        let settings = busbar_contract::plugin_settings::ResolvedSettings::from(settings)
            .encode()
            .map_err(|e| e.to_string())?;
        Ok(Some(Section {
            at,
            settings,
            reserved,
        }))
    }

    fn walk(&self, path: &[&str]) -> Option<&Value> {
        path.iter()
            .try_fold(&self.value, |v, k| v.get(*k))
            .filter(|v| !v.is_null())
    }

    #[must_use]
    pub fn position(&self, path: &[String]) -> Option<Position> {
        self.probe(path, "")
            .ok()
            .and_then(|(_, e)| e.location())
            .map(|l| Position {
                line: l.line() as usize,
                column: l.column() as usize,
            })
    }

    #[must_use]
    pub fn refusal(&self, path: &[String], reason: &str) -> String {
        // 1.5.5's wording, kept: `<path>: <reason> at line L column C`, the path written
        // `a.b[0].c` and the position the parser gives the node.
        match self.probe(path, reason) {
            Ok((at, e)) => {
                let head = if at.is_empty() {
                    String::new()
                } else {
                    format!("{at}: ")
                };
                match e.location() {
                    Some(l) => format!("{head}{reason} at line {} column {}", l.line(), l.column()),
                    None => format!("{head}{reason}"),
                }
            }
            Err(()) => format!("{}: {reason}", path.join(".")),
        }
    }

    #[must_use]
    pub fn refuse(&self, section: &Section, reason: &str) -> String {
        section
            .at
            .first()
            .map_or_else(|| reason.to_owned(), |p| self.refusal(p, reason))
    }

    /// The parser's error at the node `path` names, and that node's path as 1.5.5 wrote it.
    fn probe(&self, path: &[String], reason: &str) -> Result<(String, yaml::Error), ()> {
        let found = std::cell::Cell::new(false);
        let at = std::cell::RefCell::new(String::new());
        let seed = Probe {
            path,
            reason,
            found: &found,
            at: &at,
        };
        match yaml::with_deserializer(&self.text, |d| seed.deserialize(d)) {
            Err(e) if found.get() => Ok((at.into_inner(), e)),
            _ => Err(()),
        }
    }
}

pub fn strip(verb: &str, mut section: Value, reserved: &mut Vec<(Vec<String>, Value)>) -> Value {
    use busbar_contract::section::RESERVED_SECTION_KEYS;
    let at = [verb.to_owned()];
    let Some(map) = section.as_object_mut() else {
        return section;
    };
    if crate::config::prepass::sets_at_block_top(verb) {
        take(map, &at, |k| RESERVED_SECTION_KEYS.contains(&k), reserved);
        for (name, set) in map.iter_mut() {
            strip_set(
                set,
                &[&at[..], std::slice::from_ref(name)].concat(),
                &is_reserved,
                reserved,
            );
        }
        return section;
    }
    // The member-set keys this verb's plane declared are core's in its block, as its settings are.
    let set_keys = crate::config::prepass::declared_set_keys(verb);
    let reserved_here = |key: &str| is_reserved(key) || set_keys.contains(&key);
    take(map, &at, reserved_here, reserved);

    for set_key in &set_keys {
        let sets_at = [verb.to_owned(), (*set_key).to_owned()];
        let lifted = reserved.iter().rev().find(|(p, _)| p[..] == sets_at[..]);
        if let Some(Value::Object(mut sets)) = lifted.map(|(_, v)| v.clone()) {
            for (name, set) in &mut sets {
                strip_set(
                    set,
                    &[&sets_at[..], std::slice::from_ref(name)].concat(),
                    &reserved_here,
                    reserved,
                );
            }
        }
    }
    for (name, entry) in map.iter_mut() {
        if let Some(inner) = entry.as_object_mut() {
            take(
                inner,
                &[&at[..], std::slice::from_ref(name)].concat(),
                reserved_here,
                reserved,
            );
        }
    }
    section
}

fn strip_set(
    set: &mut Value,
    at: &[String],
    reserved_here: &dyn Fn(&str) -> bool,
    reserved: &mut Vec<(Vec<String>, Value)>,
) {
    let Some(map) = set.as_object_mut() else {
        return;
    };
    take(map, at, reserved_here, reserved);
    if let Some(Value::Array(members)) = map.get_mut(SET_MEMBERS_KEY) {
        for (i, member) in members.iter_mut().enumerate() {
            if let Some(m) = member.as_object_mut() {
                let path = [at, &[SET_MEMBERS_KEY.to_owned(), i.to_string()][..]].concat();
                take(m, &path, reserved_here, reserved);
            }
        }
    }
}

fn take(
    map: &mut Map<String, Value>,
    at: &[String],
    reserved_here: impl Fn(&str) -> bool,
    reserved: &mut Vec<(Vec<String>, Value)>,
) {
    let keys: Vec<String> = map
        .keys()
        .filter(|k| reserved_here(k.as_str()))
        .cloned()
        .collect();
    for k in keys {
        if let Some(v) = map.remove(&k) {
            reserved.push(([at, std::slice::from_ref(&k)].concat(), v));
        }
    }
}

struct Probe<'p> {
    path: &'p [String],
    reason: &'p str,
    found: &'p std::cell::Cell<bool>,
    /// The path walked so far, written as 1.5.5 wrote it (`a.b[0].c`).
    at: &'p std::cell::RefCell<String>,
}

impl Probe<'_> {
    fn here<E: de::Error>(self) -> Result<(), E> {
        self.found.set(self.path.is_empty());
        Err(E::custom(self.reason))
    }
}

impl<'de> DeserializeSeed<'de> for Probe<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<(), D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Probe<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any node")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let Some((head, rest)) = self.path.split_first() else {
            return self.here();
        };
        while let Some(key) = map.next_key::<String>()? {
            if key == *head {
                {
                    let mut at = self.at.borrow_mut();
                    if !at.is_empty() {
                        at.push('.');
                    }
                    at.push_str(head);
                }
                return map.next_value_seed(Probe { path: rest, ..self });
            }
            map.next_value::<IgnoredAny>()?;
        }
        Err(de::Error::custom(self.reason))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let reason = self.reason;
        let Some((head, rest)) = self.path.split_first() else {
            return self.here();
        };
        let index: usize = head.parse().map_err(|_| de::Error::custom(reason))?;
        for _ in 0..index {
            if seq.next_element::<IgnoredAny>()?.is_none() {
                return Err(de::Error::custom(reason));
            }
        }
        {
            let mut at = self.at.borrow_mut();
            if at.is_empty() {
                at.push('.');
            }
            at.push('[');
            at.push_str(&index.to_string());
            at.push(']');
        }
        seq.next_element_seed(Probe { path: rest, ..self })?;
        Err(de::Error::custom(reason))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        self.here()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        self.here()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        self.here()
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        self.here()
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        self.here()
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.here()
    }
    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.here()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/deal.rs"]
mod tests;
