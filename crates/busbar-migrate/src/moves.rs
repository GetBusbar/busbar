// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the boundary moves (ARCH-PLAN E16): the 1.5.5 shapes core used to own that 1.6.0 hands to a
//! plugin kind, moved by generic mechanisms only. Core names no plugin and no plane here: every move
//! is driven by what the installed plugins declare, handed in by the boot as [`Moves`] (built from
//! the registry's declarations; empty on a build whose plugins declare nothing, and the chain then
//! moves nothing).
//!
//! - **Adopted roots** ([`Adopted`]): a plane or auth image declares a legacy root path it adopts
//!   (`D_ADOPTS_ROOT`); the value moves into that plane's root block (`<term>.<path>`) or into an auth
//!   instance under `identity-providers:` (the whole block as its `settings`, or one settings key),
//!   optionally joining `auth.chain` and binding plane routes (`<term>.routes.<id>.auth_instances`).
//! - **The price table** ([`Moves::card_term`]): the 1.5.5 root `rate_card:` priced the lanes of one
//!   plane; it moves to `<term>.rate_card` with each `<class>_utok` written as `units.<class>` (the
//!   suffix rule), and the 1.5.5 tier defaults written explicitly so every figure prices as it did.
//!   The root `per_request_fee:` moves to `<term>.fees.per_request`.
//! - **Ordering words** ([`Moves::strategy_words`]): a bare pool `hooks:` entry naming a word an
//!   admitted hook image declares, and no hook of that name, is written `{strategy: <word>}`.
//! - **Key carriers** ([`KeysCarriers`]): the fields 1.5.5's key reader took a key from, written into
//!   the keys instance's settings, so a 1.5.5 client keeps presenting its key where it did.
//!
//! A destination that already holds a value refuses CONFIG naming the path: the upgrade never
//! overwrites or merges what an operator wrote, and never guesses which of two values was meant.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::{escape_control, exact_rate, remove_kept};
use crate::patch::schema_insert;
use crate::templates::{computed, is_template};
use crate::Refusal;

/// The section auth instances are defined in (core's auth kind).
pub(crate) const AUTH_INSTANCES: &str = "identity-providers";

/// The keys core reserves inside every plane block (docs/configuration.md "Reserved names"): never a
/// registration, so never a pool whose `hooks:` names an ordering word.
const RESERVED_BLOCK_KEYS: [&str; 6] = [
    "hooks",
    "upstream_credentials",
    "usage_observations",
    "routes",
    "rate_card",
    "fees",
];

/// The suffix of a 1.5.5 tier rate (`<class>_utok`, micro-units per unit).
const RATE_SUFFIX: &str = "_utok";

/// The 1.5.5 root card's own tiers, in its order, and how an omitted one priced on 1.5.5 (the
/// 1.5.5 card grammar, docs/configuration.md `rate_card`): `None` at 0, `Some(t)` at tier `t`'s rate.
/// Written explicitly by the move, so no figure changes when the tier defaults are gone.
const LEGACY_TIERS: [(&str, Option<&str>); 4] = [
    ("input", None),
    ("output", None),
    ("cache_read", None),
    ("cache_write", Some("input")),
];

/// The key a plane block's fees use for the per-request fee (`fees: {per_request, per_session}`).
const FEE_PER_REQUEST: &str = "per_request";

/// The 1.5.5 root fee key.
const LEGACY_FEE: &str = "per_request_fee";

/// The 1.5.5 root card key, and the core-reserved card key in every plane block.
const CARD: &str = "rate_card";

/// What the installed plugins declare about the 1.5.5 shapes they take over (built by the boot from
/// the registry; nothing here is read from config.yaml). [`Moves::default`] moves nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moves {
    /// The root term of every installed plane (`D_ROOT_TERM`).
    pub terms: Vec<String>,
    /// Every legacy root path an installed image adopts (`D_ADOPTS_ROOT`).
    pub adopted: Vec<Adopted>,
    /// The root term of the plane whose lanes the 1.5.5 root `rate_card:` and `per_request_fee:`
    /// priced; `None` while core still reads the root card.
    pub card_term: Option<String>,
    /// The ordering words admitted hook images declare (`D_WORD`).
    pub strategy_words: Vec<String>,
    /// The keys instance's carriers; `None` while core's key reader has its own.
    pub keys_carriers: Option<KeysCarriers>,
    /// Whether a provider's outbound credential is bound by an explicit auth instance named in
    /// `providers.<p>.auth` ([`crate::provider_bindings`]); `false` keeps the 1.5.5 entry shape.
    pub provider_bindings: bool,
    /// Every module word an installed plugin answers to (identities and `former_names`); `None`
    /// when the boot cannot list them, and no line is reported.
    pub modules: Option<Vec<String>>,
}

/// One legacy root path an installed image adopts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted {
    /// The path from the document's root, one key per segment (`["models"]`,
    /// `["limits", "default_max_tokens"]`).
    pub from: Vec<String>,
    /// Where the value goes.
    pub to: Target,
}

/// Where an adopted value goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Into the declaring plane's root block, at the same path: `<term>.<from>`.
    Block {
        /// The plane's root term.
        term: String,
    },
    /// Into an auth instance the declaring image serves.
    Instance(Instance),
}

/// An auth instance an adopted value lands in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    /// Its name under `identity-providers:`.
    pub name: String,
    /// The `module:` word the declaring image answers to.
    pub module: String,
    /// `None`: the whole legacy value is the instance's `settings` (the instance must not exist);
    /// `Some(key)`: the value is `settings.<key>` (an existing instance gains the key).
    pub key: Option<String>,
    /// Whether the instance joins `auth.chain`.
    pub chain: bool,
    /// Plane routes the instance judges: `(term, route id)`, bound in
    /// `<term>.routes.<id>.auth_instances`.
    pub routes: Vec<(String, String)>,
}

/// The keys instance and the carriers 1.5.5's key reader took a key from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysCarriers {
    /// The keys instance's name in `auth.chain` (and under `identity-providers:` when defined).
    pub instance: String,
    /// The `module:` word that instance's image answers to.
    pub module: String,
    /// The carriers, in the order the reader tried them.
    pub carriers: Vec<String>,
}

/// The moves, in order: adopted roots, the price table, ordering words, key carriers. `resolved` is
/// the interpolated document, read where 1.5.5 decided on resolved values (none of these do: every
/// move is a move of the template text).
pub(crate) fn run(root: &mut Pairs, moves: &Moves, report: &mut Vec<String>) -> Result<(), Refusal> {
    for adopted in &moves.adopted {
        adopt(root, adopted, report)?;
    }
    if let Some(term) = &moves.card_term {
        move_card(root, term, report)?;
    }
    if !moves.strategy_words.is_empty() {
        structure_strategies(root, moves, report);
    }
    if let Some(keys) = &moves.keys_carriers {
        write_carriers(root, keys, report)?;
    }
    Ok(())
}

/// A dotted path for a report or refusal, control characters escaped.
fn shown(path: &[&str]) -> String {
    path.iter()
        .map(|segment| escape_control(segment))
        .collect::<Vec<_>>()
        .join(".")
}

/// The refusal for a destination that already holds a value.
fn occupied(to: &str, from: &str) -> Refusal {
    Refusal::Config(format!(
        "`{to}` already holds a value, and 1.6.0 moves the 1.5.5 `{from}` there; rename or remove \
         the entry at `{to}` (a registration may not take that name in 1.6.0), then boot again; \
         nothing was written"
    ))
}

/// Remove the value at `path` from `root`, and every parent mapping it leaves empty (never the
/// root). `None` when nothing is there.
fn take(root: &mut Pairs, path: &[String]) -> Option<Value> {
    let (last, parents) = path.split_last()?;
    if parents.is_empty() {
        return remove_kept(root, last);
    }
    let (first, rest) = parents.split_first()?;
    let Some(Value::Map(inner)) = root.get_key_mut(first.as_str()) else {
        return None;
    };
    let mut nested = rest.to_vec();
    nested.push(last.clone());
    let value = take(inner, &nested)?;
    if inner.is_empty() {
        remove_kept(root, first);
    }
    Some(value)
}

/// The mapping at `key` of `parent`, made when absent (a top-level key at the schema's position) or
/// null. `Err` names the path when it holds another kind.
fn map_at<'a>(
    parent: &'a mut Pairs,
    key: &str,
    top: bool,
    path: &str,
) -> Result<&'a mut Pairs, Refusal> {
    if !parent.contains_key(key) {
        if top {
            schema_insert(parent, key, Value::Map(Pairs::new()));
        } else {
            parent.insert_key(key, Value::Map(Pairs::new()));
        }
    }
    let slot = parent
        .get_key_mut(key)
        .ok_or_else(|| Refusal::Config(format!("`{path}` could not be written")))?;
    if slot.is_null() {
        *slot = Value::Map(Pairs::new());
    }
    match slot {
        Value::Map(inner) => Ok(inner),
        _ => Err(Refusal::Config(format!(
            "`{path}` is not a mapping, and 1.6.0 moves 1.5.5 settings into it; write it as a \
             mapping, then boot again; nothing was written"
        ))),
    }
}

/// Put `value` at `path` (from `root`), making the mappings on the way. `Err` when the place is
/// taken or a parent is not a mapping.
fn put(root: &mut Pairs, path: &[String], value: Value, from: &str) -> Result<(), Refusal> {
    let Some((last, parents)) = path.split_last() else {
        return Ok(());
    };
    let mut at = root;
    let mut walked: Vec<&str> = Vec::new();
    for (depth, segment) in parents.iter().enumerate() {
        walked.push(segment);
        at = map_at(at, segment, depth == 0, &shown(&walked))?;
    }
    walked.push(last);
    if at.get_key(last.as_str()).is_some_and(|slot| !slot.is_null()) {
        return Err(occupied(&shown(&walked), from));
    }
    at.insert_key(last.as_str(), value);
    Ok(())
}

/// One adopted root: the value at `from` moves to its target, one report line.
fn adopt(root: &mut Pairs, adopted: &Adopted, report: &mut Vec<String>) -> Result<(), Refusal> {
    let from: Vec<&str> = adopted.from.iter().map(String::as_str).collect();
    let from_text = shown(&from);
    // Decide before any edit: a refusal leaves the tree as it was.
    let present = lookup(root, &from).is_some_and(|value| !value.is_null());
    if !present {
        return Ok(());
    }
    match &adopted.to {
        Target::Block { term } => {
            let mut path = vec![term.clone()];
            path.extend(adopted.from.iter().cloned());
            let to: Vec<&str> = path.iter().map(String::as_str).collect();
            if lookup(root, &to).is_some_and(|value| !value.is_null()) {
                return Err(occupied(&shown(&to), &from_text));
            }
            let value = take(root, &adopted.from).unwrap_or(Value::Null);
            put(root, &path, value, &from_text)?;
            report.push(format!(
                "`{from_text}` moved to `{}`: the plane whose root term is `{}` declares it adopts \
                 this 1.5.5 root, and 1.6.0 core reads no such section of its own",
                shown(&to),
                escape_control(term)
            ));
        }
        Target::Instance(instance) => adopt_into_instance(root, adopted, instance, report)?,
    }
    Ok(())
}

/// The value at `path` from `root`, if any.
fn lookup<'a>(root: &'a Pairs, path: &[&str]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    let mut at = root.get_key(*first)?;
    for segment in rest {
        at = at.get(*segment)?;
    }
    Some(at)
}

fn adopt_into_instance(
    root: &mut Pairs,
    adopted: &Adopted,
    instance: &Instance,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let from: Vec<&str> = adopted.from.iter().map(String::as_str).collect();
    let from_text = shown(&from);
    let name = instance.name.as_str();
    let exists = lookup(root, &[AUTH_INSTANCES, name]).is_some_and(|value| !value.is_null());
    let place = match &instance.key {
        None if exists => {
            return Err(occupied(&shown(&[AUTH_INSTANCES, name]), &from_text));
        }
        None => shown(&[AUTH_INSTANCES, name, "settings"]),
        Some(key) => {
            if lookup(root, &[AUTH_INSTANCES, name, "settings", key.as_str()])
                .is_some_and(|value| !value.is_null())
            {
                return Err(occupied(
                    &shown(&[AUTH_INSTANCES, name, "settings", key.as_str()]),
                    &from_text,
                ));
            }
            shown(&[AUTH_INSTANCES, name, "settings", key.as_str()])
        }
    };
    let value = take(root, &adopted.from).unwrap_or(Value::Null);
    let instances = map_at(root, AUTH_INSTANCES, true, AUTH_INSTANCES)?;
    if !exists {
        instances.insert_key(
            name,
            Value::Map(vec![(
                Value::from("module"),
                Value::from(instance.module.as_str()),
            )]),
        );
    }
    let entry = map_at(instances, name, false, &shown(&[AUTH_INSTANCES, name]))?;
    match &instance.key {
        None => {
            entry.insert_key("settings", value);
        }
        Some(key) => {
            let settings = map_at(
                entry,
                "settings",
                false,
                &shown(&[AUTH_INSTANCES, name, "settings"]),
            )?;
            settings.insert_key(key.as_str(), value);
        }
    }
    report.push(format!(
        "`{from_text}` moved to `{place}`: the auth plugin answering to `module: {}` declares it \
         adopts this 1.5.5 root, and 1.6.0 core serves it only through that instance",
        escape_control(&instance.module)
    ));
    if instance.chain {
        join_chain(root, name, report);
    }
    for (term, route) in &instance.routes {
        bind_route(root, term, route, name, report)?;
    }
    Ok(())
}

/// `auth.chain` gains `name` when it is a list without it. A document whose `auth:` has no chain
/// list is not given one (that would change who is admitted): one line says what to add.
fn join_chain(root: &mut Pairs, name: &str, report: &mut Vec<String>) {
    let chain = match root.get_key_mut("auth") {
        Some(Value::Map(auth)) => auth.get_key_mut("chain"),
        _ => None,
    };
    match chain {
        Some(Value::Array(names)) => {
            if names.iter().any(|entry| entry.as_str() == Some(name)) {
                return;
            }
            names.push(Value::from(name));
            report.push(format!(
                "auth.chain: `{}` added, the instance that verifies what it issued (1.5.5 verified \
                 it without a chain entry)",
                escape_control(name)
            ));
        }
        _ => report.push(format!(
            "auth.chain: this config has no chain list, so `{}` was not added; add it to \
             `auth.chain` for the credentials it issues to be accepted",
            escape_control(name)
        )),
    }
}

/// `<term>.routes.<route>.auth_instances` gains `name`.
fn bind_route(
    root: &mut Pairs,
    term: &str,
    route: &str,
    name: &str,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let block = map_at(root, term, true, term)?;
    let routes = map_at(block, "routes", false, &shown(&[term, "routes"]))?;
    let entry = map_at(routes, route, false, &shown(&[term, "routes", route]))?;
    let path = shown(&[term, "routes", route, "auth_instances"]);
    let list = entry.entry_or_insert_with("auth_instances", || Value::Array(Vec::new()));
    if list.is_null() {
        *list = Value::Array(Vec::new());
    }
    let Value::Array(names) = list else {
        return Err(Refusal::Config(format!(
            "`{path}` is not a list, and 1.6.0 binds a 1.5.5 route's verifier there; write it as a \
             list, then boot again; nothing was written"
        )));
    };
    if !names.iter().any(|entry| entry.as_str() == Some(name)) {
        names.push(Value::from(name));
        report.push(format!(
            "`{path}`: `{}` added, so the route is judged by the instance that judged it on 1.5.5",
            escape_control(name)
        ));
    }
    Ok(())
}

/// D3a: the 1.5.5 root card and fee move into `term`'s block.
fn move_card(root: &mut Pairs, term: &str, report: &mut Vec<String>) -> Result<(), Refusal> {
    let has_card = root.get_key(CARD).is_some_and(|card| !card.is_null());
    let has_fee = root.get_key(LEGACY_FEE).is_some_and(|fee| !fee.is_null());
    if !has_card && !has_fee {
        return Ok(());
    }
    // Every refusal is decided before the first edit.
    let card = if has_card {
        if lookup(root, &[term, CARD]).is_some_and(|value| !value.is_null()) {
            return Err(occupied(&shown(&[term, CARD]), CARD));
        }
        let lanes = root
            .get_key(CARD)
            .map(|card| price_table(card, term))
            .transpose()?;
        lanes
    } else {
        None
    };
    if has_fee {
        if lookup(root, &[term, "fees", FEE_PER_REQUEST]).is_some_and(|value| !value.is_null()) {
            return Err(occupied(&shown(&[term, "fees", FEE_PER_REQUEST]), LEGACY_FEE));
        }
        if let Some(Value::Map(_)) = root.get_key(LEGACY_FEE) {
            return Err(Refusal::Config(format!(
                "`{LEGACY_FEE}` is not a number; 1.5.5 refused this too; write the fee as an \
                 integer, then boot again; nothing was written"
            )));
        }
    }
    if let Some(card) = card {
        remove_kept(root, CARD);
        let block = map_at(root, term, true, term)?;
        block.insert_key(CARD, card);
        report.push(format!(
            "rate_card moved to `{}.rate_card`: each lane's `<class>_utok` rate is now \
             `units.<class>` at the same figure, and each tier 1.5.5 priced by default (an omitted \
             input, output or cache_read at 0, an omitted cache_write at input) is written \
             explicitly, so every lane prices exactly as on 1.5.5",
            escape_control(term)
        ));
    }
    if has_fee {
        let fee = remove_kept(root, LEGACY_FEE).unwrap_or(Value::Null);
        let block = map_at(root, term, true, term)?;
        let fees = map_at(block, "fees", false, &shown(&[term, "fees"]))?;
        fees.insert_key(FEE_PER_REQUEST, fee);
        report.push(format!(
            "per_request_fee moved to `{}.fees.per_request`, the same figure in the same minor \
             units",
            escape_control(term)
        ));
    }
    Ok(())
}

/// The 1.5.5 card `card` in the 1.6.0 lane form: every lane's tiers under `units:`. `Err` for a
/// lane 1.5.5 never wrote (a qualified one), a templated or inexact rate (it would have to be
/// computed), or a class written twice.
fn price_table(card: &Value, term: &str) -> Result<Value, Refusal> {
    let Value::Map(lanes) = card else {
        // Not a mapping: 1.5.5 refused it, and so does the strict parse, in its own words.
        return Ok(card.clone());
    };
    let mut out = Pairs::with_capacity(lanes.len());
    for (lane, entry) in lanes {
        let lane_text = lane.as_str().unwrap_or_default();
        if lane_text.contains(busbar_kernel::governance::PLANE_LANE_SEP) {
            return Err(Refusal::Config(format!(
                "`rate_card.{}` names a qualified lane, which no 1.5.5 card held; move it to that \
                 plane's own `rate_card` by hand, then boot again; nothing was written",
                escape_control(lane_text)
            )));
        }
        let Value::Map(fields) = entry else {
            out.push((lane.clone(), entry.clone()));
            continue;
        };
        out.push((lane.clone(), Value::Map(lane_units(lane_text, fields, term)?)));
    }
    Ok(Value::Map(out))
}

/// One lane: `<class>_utok: r` becomes `units.<class>: r` (the exact rate, as the card holds it),
/// with the 1.5.5 tier defaults written explicitly; every other key is kept in place.
fn lane_units(lane: &str, fields: &Pairs, term: &str) -> Result<Pairs, Refusal> {
    let rate_of = |class: &str| -> Result<Option<Value>, Refusal> {
        let key = format!("{class}{RATE_SUFFIX}");
        let Some(source) = fields.get_key(key.as_str()) else {
            return Ok(None);
        };
        let path = format!("rate_card.{}.{key}", escape_control(lane));
        if is_template(source) {
            return Err(computed(&path));
        }
        exact_rate(source).map(|(value, _)| Some(value)).ok_or_else(|| {
            Refusal::Config(format!(
                "`{path}` is not a rate the card can hold exactly; write it as an exact decimal \
                 (at most three decimal places), then boot again; nothing was written"
            ))
        })
    };
    let mut units: Pairs = match fields.get_key("units") {
        Some(Value::Map(open)) => open.clone(),
        Some(other) if !other.is_null() => {
            return Err(Refusal::Config(format!(
                "`rate_card.{}.units` is not a mapping; 1.5.5 refused this too; nothing was written",
                escape_control(lane)
            )))
        }
        _ => Pairs::new(),
    };
    let mut kept = Pairs::new();
    let mut tiers: Vec<(String, Value)> = Vec::new();
    for (key, value) in fields {
        let Some(name) = key.as_str() else {
            kept.push((key.clone(), value.clone()));
            continue;
        };
        if name == "units" {
            continue;
        }
        match name.strip_suffix(RATE_SUFFIX) {
            Some(class) if !class.is_empty() => {
                let rate = rate_of(class)?.unwrap_or(Value::Null);
                tiers.push((class.to_owned(), rate));
            }
            _ => kept.push((key.clone(), value.clone())),
        }
    }
    for (class, default) in LEGACY_TIERS {
        if tiers.iter().any(|(written, _)| written == class) {
            continue;
        }
        let rate = match default {
            None => Value::from(0),
            Some(from) => match tiers.iter().find(|(written, _)| written == from) {
                Some((_, rate)) => rate.clone(),
                None => Value::from(0),
            },
        };
        tiers.push((class.to_owned(), rate));
    }
    // The card's own tier order first, then the open classes the lane already priced.
    let mut ordered = Pairs::with_capacity(tiers.len() + units.len());
    for (class, rate) in tiers {
        if units.contains_key(class.as_str()) {
            return Err(Refusal::Config(format!(
                "`rate_card.{lane}` prices `{class}` twice (`{class}{RATE_SUFFIX}` and \
                 `units.{class}`); keep one, then boot again; nothing was written",
                lane = escape_control(lane)
            )));
        }
        ordered.push((Value::from(class), rate));
    }
    ordered.append(&mut units);
    let _ = term;
    kept.push((Value::from("units"), Value::Map(ordered)));
    Ok(kept)
}

/// A bare pool `hooks:` entry naming a declared ordering word, in any plane block, becomes
/// `{strategy: <word>}` unless a hook of that name is defined (then it names the hook, as written).
fn structure_strategies(root: &mut Pairs, moves: &Moves, report: &mut Vec<String>) {
    let defined: Vec<String> = root
        .get_key("hooks")
        .and_then(Value::as_mapping)
        .map(|hooks| {
            hooks
                .iter()
                .filter_map(|(name, _)| name.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let adopted: Vec<&str> = moves
        .adopted
        .iter()
        .filter(|adopted| matches!(adopted.to, Target::Block { .. }))
        .filter_map(|adopted| adopted.from.first().map(String::as_str))
        .collect();
    for term in &moves.terms {
        let Some(Value::Map(block)) = root.get_key_mut(term.as_str()) else {
            continue;
        };
        for (pool, entry) in block.iter_mut() {
            let Some(pool) = pool.as_str() else { continue };
            if RESERVED_BLOCK_KEYS.contains(&pool) || adopted.contains(&pool) {
                continue;
            }
            let Some(Value::Array(hooks)) = entry.get_mut("hooks") else {
                continue;
            };
            for hook in hooks.iter_mut() {
                let Some(word) = hook.as_str().map(str::to_owned) else {
                    continue;
                };
                if !moves.strategy_words.contains(&word) || defined.contains(&word) {
                    continue;
                }
                *hook = Value::Map(vec![(Value::from("strategy"), Value::from(word.as_str()))]);
                report.push(format!(
                    "{}.{}.hooks: `{}` is now `{{strategy: {}}}`, the ordering an admitted hook \
                     plugin declares under that word (1.6.0 core reserves no ordering word)",
                    escape_control(term),
                    escape_control(pool),
                    escape_control(&word),
                    escape_control(&word)
                ));
            }
        }
    }
}

/// The keys instance named in `auth.chain` gains `settings.carriers`, defined under
/// `identity-providers:` when the chain names it bare. A config whose chain does not name it, or
/// whose instance already states its carriers, is left as written.
fn write_carriers(root: &mut Pairs, keys: &KeysCarriers, report: &mut Vec<String>) -> Result<(), Refusal> {
    let name = keys.instance.as_str();
    let chained = root
        .get_key("auth")
        .and_then(|auth| auth.get("chain"))
        .and_then(Value::as_sequence)
        .is_some_and(|chain| chain.iter().any(|entry| entry.as_str() == Some(name)));
    if !chained || keys.carriers.is_empty() {
        return Ok(());
    }
    if lookup(root, &[AUTH_INSTANCES, name, "settings", "carriers"]).is_some() {
        return Ok(());
    }
    let instances = map_at(root, AUTH_INSTANCES, true, AUTH_INSTANCES)?;
    if !instances.contains_key(name) || instances.get_key(name).is_some_and(Value::is_null) {
        instances.insert_key(
            name,
            Value::Map(vec![(Value::from("module"), Value::from(keys.module.as_str()))]),
        );
    }
    let entry = map_at(instances, name, false, &shown(&[AUTH_INSTANCES, name]))?;
    let settings = map_at(entry, "settings", false, &shown(&[AUTH_INSTANCES, name, "settings"]))?;
    settings.insert_key(
        "carriers",
        Value::Array(keys.carriers.iter().map(|c| Value::from(c.as_str())).collect()),
    );
    report.push(format!(
        "{AUTH_INSTANCES}.{}.settings.carriers: {} written, the fields 1.5.5's key reader took a \
         key from, so a 1.5.5 client keeps presenting its key where it did",
        escape_control(name),
        keys.carriers
            .iter()
            .map(|c| escape_control(c))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    Ok(())
}

#[cfg(test)]
#[path = "tests/moves_tests.rs"]
mod tests;
