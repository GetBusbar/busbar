// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! 1d, the boundary moves (ARCH-PLAN E16, DESIGN-REVIEW E16-C1): the 1.5.5 shapes core used to own
//! that 1.6.0 hands to a plane, moved by generic mechanisms only. Core names no plugin and no plane
//! here: every move is driven by what the installed planes declare, handed in by the boot as
//! [`Moves`] (built from the registry's declarations; empty on a build whose planes declare
//! nothing, and the chain then moves nothing).
//!
//! - **Adopted roots** ([`Adopted`], `D_ADOPTS_ROOT`): a plane declares a legacy root path
//!   (`AR_FROM`) and where it goes inside its block (`AR_INTO`); the value moves to
//!   `<term>.<into>`, as written.
//! - **The price table** ([`LegacyPlane`], `D_LEGACY_CLASS`): the 1.5.5 root `rate_card:` priced the
//!   lanes of the one plane that declares legacy names; it moves to `<term>.rate_card`, each lane
//!   field written as `units.<class>` by that plane's map and nothing else. A field the map names no
//!   class for refuses the upgrade naming it: a price is never dropped and never zeroed. Each class
//!   the map names that a lane does not price is written at 0, as 1.5.5 billed an omitted tier. The
//!   root `per_request_fee:` moves to `<term>.fees.per_request`.
//! - **The 1.5.5 surface stays open** ([`keep_legacy_open`]): 1.5.5 served that plane's surface
//!   for every document, and 1.6.0 opens a plane only when its section is written (LAW 7). A 1.5.5
//!   document that names upstreams (root `providers:`) and leaves nothing for that plane to adopt gets
//!   `<term>: {}`, so the upgraded node keeps serving it.
//! - **The one member shape** ([`GroupPaths`], `D_GROUP_PATH`): each group a plane declares is
//!   written as the one group reader reads it (a member named by the legacy member key becomes `{name: x}`); a group that
//!   reader refuses is removed with a warning, so an upgraded configuration is never refused for it.
//! - **Ordering words** ([`Moves::strategy_words`]): a bare group `hooks:` entry naming a word an
//!   admitted hook image declares, and no hook of that name, is written `{strategy: <word>}`.
//! - **Key carriers** ([`KeysCarriers`]): the fields 1.5.5's key reader took a key from (data the
//!   distribution states, never a literal here), written into the keys instance's settings.
//!
//! A destination that already holds a value refuses CONFIG naming the path: the upgrade never
//! overwrites, merges or renames what an operator wrote.

use busbar_contract::yaml::{MappingExt, Pairs, Value, ValueExt};

use crate::migrate_1_6::{escape_control, exact_rate, remove_kept};
use crate::patch::schema_insert;
use crate::templates::{computed, is_template};
use crate::Refusal;

/// The section auth instances are defined in (core's auth kind).
const AUTH_INSTANCES: &str = "identity-providers";

/// The keys core reserves inside every plane block (docs/configuration.md "Reserved names"): never a
/// registration, so never a group whose `hooks:` names an ordering word.
const RESERVED_BLOCK_KEYS: [&str; 6] = [
    "hooks",
    "upstream_credentials",
    "usage_observations",
    "routes",
    "rate_card",
    "fees",
];

/// The key a plane block's fees use for the per-request fee (`fees: {per_request, per_session}`).
const FEE_PER_REQUEST: &str = "per_request";

/// The 1.5.5 root fee key.
const LEGACY_FEE: &str = "per_request_fee";

/// The 1.5.5 root rate card key, and the core-reserved rate card key in every plane block.
const RATE_CARD: &str = "rate_card";

/// Core's root section of named upstreams (the generic providers library).
const PROVIDERS: &str = "providers";

/// What the installed planes declare about the 1.5.5 shapes they take over (built by the boot from
/// the registry; nothing here is read from config.yaml). [`Moves::default`] moves nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moves {
    /// The root term of every installed plane (`D_ROOT_TERM`).
    pub terms: Vec<String>,
    /// Every legacy root path an installed plane adopts (`D_ADOPTS_ROOT`).
    pub adopted: Vec<Adopted>,
    /// The one plane that declares legacy names, and its map; `None` when no installed plane
    /// declares them (the price table then moves only when [`Self::legacy_required`] is off).
    pub legacy: Option<LegacyPlane>,
    /// Whether the 1.5.5 price table (root `rate_card:` and `per_request_fee:`) must have the plane
    /// that declares legacy names. The boot's facts set it: no root rate card is read at run time, so
    /// with [`Self::legacy`] `None` a 1.5.5 price table refuses CONFIG naming the earlier names it
    /// prices by (`refuse_unowned_price_table`), never left at the root and never priced under
    /// classes core holds. Off in [`Moves::default`], which moves nothing.
    pub legacy_required: bool,
    /// The ordering words admitted hook images declare (`D_WORD`).
    pub strategy_words: Vec<String>,
    /// The keys instance's carriers; `None` while core's key reader has its own.
    pub keys_carriers: Option<KeysCarriers>,
    /// Every module word an installed plugin answers to (identities and `former_names`); `None`
    /// when the boot cannot list them, and no line is reported.
    pub modules: Option<Vec<String>>,
    /// The exporters 1.5.5 linked in that this distribution ships as separately installed plugins
    /// (data the distribution states, `[package.metadata.busbar.installed-exporters]`; never a
    /// literal here): each 1.5.5 instance naming one is carried as `uninstalled` (UD-36, UD-64).
    pub installed_exporters: Vec<InstalledExporter>,
    /// Where each installed plane keeps its member groups and its registrations in its block
    /// (`D_GROUP_PATH`, `D_UPSTREAM_PATH`): the groups [`Moves`] writes in the one member shape.
    pub groups: Vec<GroupPaths>,
    /// What a 1.5.5 node granted and routed by, as the plane that declares the 1.5.5 names states it;
    /// `None` when no installed plane declares them (no grant is written, no 1.5.5 entry is routed).
    /// Apart from [`Moves::legacy`]: it moves nothing, it only names.
    pub reach: Option<LegacyReach>,
    /// The `fetch` endpoint positions each installed module declares (`D_ENDPOINT_PATH`), under every
    /// word it answers to: where the upgrade writes a portless non-web URL's port
    /// ([`crate::FetchPaths`], BND-OPERATOR-HOSTS (b)). Empty: no position is read. It moves nothing.
    pub fetch_paths: Vec<crate::FetchPaths>,
    /// The default port of each URL scheme a plugin's distribution entry states as migration data
    /// (`[package.metadata.busbar.scheme-ports]`, handed in by the boot): the one source of the port the
    /// upgrade writes into a portless URL at a `fetch` position ([`crate::SchemePort`]). Empty: no scheme
    /// has a port, and each such URL is left as written with a report line. It moves nothing.
    pub scheme_ports: Vec<crate::SchemePort>,
}

/// The 1.5.5 grant and routed entries of the plane that declares the 1.5.5 names (`D_LEGACY_CLASS`),
/// as that plane declares them: core spells none of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyReach {
    /// Its root term (`D_ROOT_TERM`): a 1.5.5 grant is that plane's grant, `allowed_<root term>`.
    pub term: String,
    /// The scope kind it declares a grant is checked under (its routes' walk kind, else
    /// `D_CHECKED_KIND`): the stored kind of a 1.5.5 grant.
    pub kind: String,
    /// The 1.5.5 root sections of routed entries it adopts (`D_ADOPTS_ROOT` `AR_FROM`, one key per
    /// segment), each entry naming the `provider` it reaches.
    pub routed: Vec<Vec<String>>,
}

/// Where one plane's member groups and registrations sit inside its block (`D_GROUP_PATH`,
/// `D_UPSTREAM_PATH`, RFC 6901 pointers each ending in its only `*`), and the member noun it declares.
/// Only the group pointers handed in are rewritten: a plane that declares no group path has no member
/// groups (the boot reads none), and none are rewritten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPaths {
    /// The plane's root term.
    pub term: String,
    /// `D_GROUP_PATH`.
    pub groups: Vec<String>,
    /// `D_UPSTREAM_PATH`.
    pub upstreams: Vec<String>,
    /// The plane's declared member noun (`noun.member`): the key a 1.5.5 member of its groups named
    /// its entry by, rewritten to the one member key. `None` when the plane states no member noun:
    /// it had no 1.5.5 spelling, and no member key is renamed.
    pub legacy_member_key: Option<String>,
}

/// One legacy root path a plane adopts (`D_ADOPTS_ROOT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adopted {
    /// `AR_FROM`: the path from the document's root, one key per segment
    /// (`["limits", "default_max_tokens"]`).
    pub from: Vec<String>,
    /// The declaring plane's root term.
    pub term: String,
    /// `AR_INTO`: the path inside the plane's block, one key per segment.
    pub into: Vec<String>,
}

/// The plane an unqualified 1.5.5 lane belongs to (the one plane declaring `D_LEGACY_CLASS`), and
/// its map: `(LG_FROM, LG_CLASS)`, a 1.5.5 column, rate card field or API member name to one of its
/// declared usage classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyPlane {
    /// The plane's root term.
    pub term: String,
    /// `(legacy name, class)`.
    pub classes: Vec<(String, String)>,
}

/// The separator of a protocol-qualified legacy name, `<1.5.5 rate field>.<1.5.5 protocol word>`
/// (`LG_FROM`): the class 1.5.5 billed that field's tokens in on that protocol. The words on both
/// sides are the plane's; the upgrade only splits and matches them.
pub(crate) const PROTOCOL_QUALIFIER: char = '.';

impl Moves {
    /// The root term of the plane that declares the 1.5.5 names (its [`LegacyReach`], else its
    /// [`LegacyPlane`]): the block that holds what 1.5.5 kept under that root. `None` when no installed
    /// plane declares them.
    #[must_use]
    pub fn legacy_term(&self) -> Option<&str> {
        self.reach
            .as_ref()
            .map(|reach| reach.term.as_str())
            .or_else(|| self.legacy.as_ref().map(|legacy| legacy.term.as_str()))
    }
}

impl LegacyPlane {
    /// The class `name` maps to, if declared.
    pub(crate) fn class_of(&self, name: &str) -> Option<&str> {
        self.classes
            .iter()
            .find(|(from, _)| from == name)
            .map(|(_, class)| class.as_str())
    }

    /// Whether the map states any protocol-qualified row for the 1.5.5 field `field`
    /// (`<field>.<word>`, [`PROTOCOL_QUALIFIER`]).
    pub(crate) fn qualifies(&self, field: &str) -> bool {
        self.classes.iter().any(|(from, _)| {
            from.strip_prefix(field)
                .and_then(|rest| rest.strip_prefix(PROTOCOL_QUALIFIER))
                .is_some_and(|word| !word.is_empty())
        })
    }

    /// The class the row `<field>.<protocol>` names: the class 1.5.5 billed `field`'s tokens in on
    /// `protocol`. `None` when the map states no such row.
    pub(crate) fn on_protocol(&self, field: &str, protocol: &str) -> Option<&str> {
        self.class_of(&format!("{field}{PROTOCOL_QUALIFIER}{protocol}"))
    }

    /// Every class the map names that a rate card lane prices, in first-declared order. A fee unit
    /// (`per_request`, `per_session`: core vocabulary) the map names for a 1.5.5 fee (its stored
    /// column, its API member) is priced by the plane's `fees`, never by a lane, and a rate card naming
    /// one is refused (BUSBAR-3118); the 1.5.5 fee itself moves to `fees` exactly.
    fn classes(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for (_, class) in &self.classes {
            let fee = matches!(
                class.as_str(),
                busbar_contract::plane::PER_REQUEST | busbar_contract::plane::PER_SESSION
            );
            if !fee && !out.contains(&class.as_str()) {
                out.push(class);
            }
        }
        out
    }
}

/// One exporter 1.5.5 linked in that is a separately installed plugin in this distribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledExporter {
    /// The plugin's identity (its manifest name), the one to install.
    pub identity: String,
    /// The `module:` words a 1.5.5 config named it by.
    pub words: Vec<String>,
}

/// The 1.5.5 `module:` words of the exporters the 1.x markers name by their telemetry role (data the
/// distribution states, `[package.metadata.busbar.installed-exporter-roles]`; never a literal here).
/// Empty words by default: a marker then names no exporter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExporterRoles {
    /// The exporter the retired top-level `metrics:` block folded under (its export type key).
    pub metrics: String,
    /// The exporter the retired `observability:` trace URL folded into.
    pub traces: String,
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

/// The moves, in order: adopted roots, the price table, ordering words, key carriers. Every move
/// edits the template tree only: a value moves with its `${VAR}` references, and nothing is
/// decided on an interpolated value.
pub(crate) fn run(
    root: &mut Pairs,
    moves: &Moves,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    if moves.legacy_required && moves.legacy.is_none() {
        refuse_unowned_price_table(root)?;
    }
    for adopted in &moves.adopted {
        // Money: while a plane declares the legacy names, the 1.5.5 root rate card and fee are its
        // price table, converted exactly by `move_rate_card` (every lane field to `units.<class>`, an
        // unmapped one refused); a raw adoption of either would carry the 1.5.5 field names
        // unpriced, so only the typed pass moves them.
        if moves.legacy.is_some()
            && matches!(adopted.from.as_slice(), [root_key] if root_key == RATE_CARD || root_key == LEGACY_FEE)
        {
            continue;
        }
        adopt(root, adopted, report)?;
    }
    if let Some(legacy) = &moves.legacy {
        move_rate_card(root, legacy, report)?;
        keep_legacy_open(root, legacy, report)?;
    }
    for paths in &moves.groups {
        member_shape(root, paths, report);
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
pub(crate) fn take(root: &mut Pairs, path: &[String]) -> Option<Value> {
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
    if at
        .get_key(last.as_str())
        .is_some_and(|slot| !slot.is_null())
    {
        return Err(occupied(&shown(&walked), from));
    }
    at.insert_key(last.as_str(), value);
    Ok(())
}

/// The value at `path` from `root`, if any.
pub(crate) fn lookup<'a>(root: &'a Pairs, path: &[&str]) -> Option<&'a Value> {
    let (first, rest) = path.split_first()?;
    let mut at = root.get_key(*first)?;
    for segment in rest {
        at = at.get(*segment)?;
    }
    Some(at)
}

/// THE MOVE EXECUTOR, shared by the 1.5.5 step's passes and the adopted roots: the
/// value at `from` moves, as written, to `to` (the mappings on the way made, every mapping `from`
/// leaves empty removed). The caller has checked that `from` holds a value; a destination that
/// holds one refuses CONFIG naming it (`from_text` names the source), never overwritten or merged.
pub(crate) fn relocate(
    root: &mut Pairs,
    from: &[String],
    to: &[String],
    from_text: &str,
) -> Result<(), Refusal> {
    let value = take(root, from).unwrap_or(Value::Null);
    put(root, to, value, from_text)
}

/// One adopted root: the value at `from` moves to `<term>.<into>`, one report line. An occupied
/// destination refuses before any edit.
fn adopt(root: &mut Pairs, adopted: &Adopted, report: &mut Vec<String>) -> Result<(), Refusal> {
    let from: Vec<&str> = adopted.from.iter().map(String::as_str).collect();
    let from_text = shown(&from);
    if !lookup(root, &from).is_some_and(|value| !value.is_null()) || adopted.into.is_empty() {
        return Ok(());
    }
    let mut path = vec![adopted.term.clone()];
    path.extend(adopted.into.iter().cloned());
    let to: Vec<&str> = path.iter().map(String::as_str).collect();
    if lookup(root, &to).is_some_and(|value| !value.is_null()) {
        return Err(occupied(&shown(&to), &from_text));
    }
    relocate(root, &adopted.from, &path, &from_text)?;
    report.push(format!(
        "`{from_text}` moved to `{}`: the plane whose root term is `{}` declares it adopts this \
         1.5.5 root, and 1.6.0 core reads no such section of its own",
        shown(&to),
        escape_control(&adopted.term)
    ));
    Ok(())
}

/// The 1.5.5 price table with no installed plane declaring the earlier names it prices by
/// ([`Moves::legacy_required`] with no [`Moves::legacy`]): CONFIG naming each earlier name the root
/// `rate_card:` lanes and `per_request_fee:` use, so the operator admits the plane that served the
/// 1.5.5 lanes. Core holds no class for those names: a price is never moved under one it picked,
/// never left at the root, never dropped. A document with no price table passes.
fn refuse_unowned_price_table(root: &Pairs) -> Result<(), Refusal> {
    let mut names: Vec<String> = Vec::new();
    if let Some(Value::Map(lanes)) = root.get_key(RATE_CARD) {
        for (_, entry) in lanes {
            let Value::Map(fields) = entry else { continue };
            for (key, _) in fields {
                let name = escape_control(key.as_str().unwrap_or_default());
                if name != "units" && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    if root.get_key(LEGACY_FEE).is_some_and(|fee| !fee.is_null()) {
        names.push(LEGACY_FEE.to_owned());
    }
    let has_rate_card = root
        .get_key(RATE_CARD)
        .is_some_and(|table| !table.is_null());
    if names.is_empty() && !has_rate_card {
        return Ok(());
    }
    let named = if names.is_empty() {
        String::new()
    } else {
        format!(
            " by the earlier names {}",
            names
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    Err(Refusal::Config(format!(
        "the 1.5.5 price table (`{RATE_CARD}:`, `{LEGACY_FEE}:`) prices the 1.5.5 lanes{named}, and \
         no admitted plane declares a class for them (`D_LEGACY_CLASS`): the plane that served the \
         1.5.5 lanes is not admitted to this binary, so these prices cannot move and are never \
         dropped or guessed. Admit that plane (a build that links it, or its signed image in the \
         plugins directory under a current `plugins:` block), then boot again; nothing was written"
    )))
}

/// D3a: the 1.5.5 root rate card and fee move into the legacy plane's block.
fn move_rate_card(
    root: &mut Pairs,
    legacy: &LegacyPlane,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let term = legacy.term.as_str();
    let has_rate_card = root
        .get_key(RATE_CARD)
        .is_some_and(|table| !table.is_null());
    let has_fee = root.get_key(LEGACY_FEE).is_some_and(|fee| !fee.is_null());
    if !has_rate_card && !has_fee {
        return Ok(());
    }
    // Any refusal below discards the whole plan. A protocol-qualified field was converted by the
    // 1d pass (`migrate_1_6::convert_by_protocol`) before this move; nothing is defaulted here.
    let table = if has_rate_card {
        if lookup(root, &[term, RATE_CARD]).is_some_and(|value| !value.is_null()) {
            return Err(occupied(&shown(&[term, RATE_CARD]), RATE_CARD));
        }
        root.get_key(RATE_CARD)
            .map(|table| price_table(table, legacy))
            .transpose()?
    } else {
        None
    };
    if has_fee
        && lookup(root, &[term, "fees", FEE_PER_REQUEST]).is_some_and(|value| !value.is_null())
    {
        return Err(occupied(
            &shown(&[term, "fees", FEE_PER_REQUEST]),
            LEGACY_FEE,
        ));
    }
    if let Some((table, zeroed)) = table {
        remove_kept(root, RATE_CARD);
        let block = map_at(root, term, true, term)?;
        block.insert_key(RATE_CARD, table);
        report.push(format!(
            "rate_card moved to `{}.rate_card`: each lane field is now `units.<class>` at the same \
             figure, by the classes the plane declares for its 1.5.5 names",
            escape_control(term)
        ));
        // INTERFACE-MOVE row 10: 1.6.0 refuses a present card that leaves a price-required class
        // unpriced, so each class a 1.5.5 lane left unstated is stated at 0 (what 1.5.5 billed it),
        // one report line per class.
        for (class, lanes) in zeroed {
            report.push(format!(
                "`{}.rate_card` units.{}: written at 0 on lane(s) {} (1.5.5 billed this class at \
                 nothing where a lane left it unstated, so 0 keeps the same money; 1.6.0 refuses a \
                 present rate card that leaves a price-required class unpriced)",
                escape_control(term),
                escape_control(&class),
                lanes
                    .iter()
                    .map(|lane| escape_control(lane))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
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

/// The plane 1.5.5's surface belongs to (the one declaring legacy names) stays open on the
/// upgraded document: 1.5.5 served it whatever the document wrote, and 1.6.0 opens a plane only
/// when its section is present. When the document names upstreams (`providers:`) and the moves
/// above left that plane no section (nothing adopted, no rate card, no fee, none written), its section
/// is written empty, so the plane is opened at its defaults and keeps serving those providers. A
/// section the operator wrote, even blank, is kept as written.
fn keep_legacy_open(
    root: &mut Pairs,
    legacy: &LegacyPlane,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
    let term = legacy.term.as_str();
    let has_providers = root
        .get_key(PROVIDERS)
        .is_some_and(|value| !value.is_null());
    if !has_providers || root.contains_key(term) {
        return Ok(());
    }
    map_at(root, term, true, term)?;
    report.push(format!(
        "`{}: {{}}` written: 1.5.5 served this plane's surface for every document, and 1.6.0 opens \
         a plane only when its section is written; an empty section serves it at its defaults, so \
         the 1.5.5 `providers:` keep being served",
        escape_control(term)
    ));
    Ok(())
}

/// The 1.5.5 rate card in the 1.6.0 lane form, and each class it wrote at 0 with the lanes it was
/// written on (in the plane's class order, each lane in card order). `Err` for a lane 1.5.5 never
/// wrote (a qualified one), a field the plane's map names no class for, a templated or inexact
/// rate, or a class priced twice.
fn price_table(table: &Value, legacy: &LegacyPlane) -> Result<(Value, ZeroedClasses), Refusal> {
    let mut zeroed: ZeroedClasses = legacy
        .classes()
        .into_iter()
        .map(|class| (class.to_owned(), Vec::new()))
        .collect();
    let Value::Map(lanes) = table else {
        // Not a mapping: 1.5.5 refused it, and so does the strict parse, in its own words.
        return Ok((table.clone(), Vec::new()));
    };
    let mut out = Pairs::with_capacity(lanes.len());
    for (lane, entry) in lanes {
        let lane_text = lane.as_str().unwrap_or_default();
        if lane_text.contains(busbar_kernel::governance::PLANE_LANE_SEP) {
            return Err(Refusal::Config(format!(
                "`rate_card.{}` names a qualified lane, which no 1.5.5 rate card held; move it to that \
                 plane's own `rate_card` by hand, then boot again; nothing was written",
                escape_control(lane_text)
            )));
        }
        let Value::Map(fields) = entry else {
            out.push((lane.clone(), entry.clone()));
            continue;
        };
        let (units, written_at_0) = lane_units(lane_text, fields, legacy)?;
        for class in written_at_0 {
            if let Some((_, on)) = zeroed.iter_mut().find(|(zero, _)| *zero == class) {
                on.push(lane_text.to_owned());
            }
        }
        out.push((lane.clone(), Value::Map(units)));
    }
    zeroed.retain(|(_, on)| !on.is_empty());
    Ok((Value::Map(out), zeroed))
}

/// Each class the price table wrote at 0 for a lane that left it unstated, with those lanes.
type ZeroedClasses = Vec<(String, Vec<String>)>;

/// One lane: every field but `units` becomes `units.<class>` (the exact rate, as the rate card holds it)
/// by the plane's map; each class the map names that the lane leaves unpriced is written at 0; the
/// open classes the lane already priced follow. With the lane's units, the classes written at 0.
fn lane_units(
    lane: &str,
    fields: &Pairs,
    legacy: &LegacyPlane,
) -> Result<(Pairs, Vec<String>), Refusal> {
    let lane_shown = escape_control(lane);
    let mut units: Pairs = match fields.get_key("units") {
        Some(Value::Map(open)) => open.clone(),
        Some(other) if !other.is_null() => {
            return Err(Refusal::Config(format!(
                "`rate_card.{lane_shown}.units` is not a mapping; 1.5.5 refused this too; nothing \
                 was written"
            )))
        }
        _ => Pairs::new(),
    };
    let mut priced: Vec<(String, Value)> = Vec::new();
    for (key, source) in fields {
        let name = key.as_str().unwrap_or_default();
        if name == "units" {
            continue;
        }
        let path = format!("rate_card.{lane_shown}.{}", escape_control(name));
        let Some(class) = legacy.class_of(name) else {
            return Err(Refusal::Config(format!(
                "`{path}`: the plane `{}` declares no usage class for the 1.5.5 name `{}`, so this \
                 price cannot move and is never dropped; nothing was written",
                escape_control(&legacy.term),
                escape_control(name)
            )));
        };
        if is_template(source) {
            return Err(computed(&path));
        }
        let (rate, _) = exact_rate(source).ok_or_else(|| {
            Refusal::Config(format!(
                "`{path}` is a rate the rate card cannot hold exactly (it holds whole nano-units: at \
                 most three decimal places of micro-units, so a finer rate is never rounded); write \
                 it as an exact decimal with at most three decimal places, then boot again; nothing \
                 was written"
            ))
        })?;
        if priced.iter().any(|(written, _)| written == class) || units.contains_key(class) {
            return Err(Refusal::Config(format!(
                "`rate_card.{lane_shown}` prices class `{class}` twice; keep one, then boot \
                 again; nothing was written"
            )));
        }
        priced.push((class.to_owned(), rate));
    }
    let mut written_at_0 = Vec::new();
    for class in legacy.classes() {
        if !priced.iter().any(|(written, _)| written == class) && !units.contains_key(class) {
            priced.push((class.to_owned(), Value::from(0)));
            written_at_0.push(class.to_owned());
        }
    }
    let mut ordered: Pairs = priced
        .into_iter()
        .map(|(class, rate)| (Value::from(class), rate))
        .collect();
    ordered.append(&mut units);
    Ok((
        vec![(Value::from("units"), Value::Map(ordered))],
        written_at_0,
    ))
}

/// Where each installed plane keeps its member sets, from the document root: its root term followed
/// by the parent of each `D_GROUP_PATH` it declares (the mapping whose entries are its sets), as
/// [`member_shape`] reads them. What core's key moves scoped to a member set run under
/// ([`crate::key_moves::MEMBER_SETS`]).
pub(crate) fn set_parents(moves: &Moves) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for paths in &moves.groups {
        for parent in paths
            .groups
            .iter()
            .filter_map(|pointer| pointer_parent(pointer))
        {
            let mut at = vec![paths.term.clone()];
            at.extend(parent);
            if !out.contains(&at) {
                out.push(at);
            }
        }
    }
    out
}

/// The decoded tokens above a pointer's final `*` (RFC 6901: `~0` is `~`, `~1` is `/`), or `None`
/// when it is no pointer ending in its only `*` (the reader refuses it; nothing moves under it).
fn pointer_parent(pointer: &str) -> Option<Vec<String>> {
    let mut tokens = pointer
        .strip_prefix('/')?
        .split('/')
        .map(|token| {
            let mut decoded = String::with_capacity(token.len());
            let mut chars = token.chars();
            while let Some(c) = chars.next() {
                decoded.push(match c {
                    '~' => match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    },
                    c => c,
                });
            }
            Some(decoded)
        })
        .collect::<Option<Vec<_>>>()?;
    (tokens.pop()? == "*" && !tokens.iter().any(|token| token == "*")).then_some(tokens)
}

/// The mapping at `path` inside `block`, if every step is one.
fn mapping_at_mut<'a>(block: &'a mut Pairs, path: &[String]) -> Option<&'a mut Pairs> {
    let mut at = block;
    for segment in path {
        at = at.get_key_mut(segment.as_str())?.as_mapping_mut()?;
    }
    Some(at)
}

/// Why the one group reader (`declared_groups`) refuses `entry` as a group, if it does: judged by
/// that reader itself over a block holding only this entry, so migrate and boot never disagree.
fn group_refusal(name: &str, entry: &Value) -> Option<String> {
    const AT: &str = "g";
    let block = Value::Map(vec![(
        Value::from(AT),
        Value::Map(vec![(Value::from(name), entry.clone())]),
    )]);
    busbar_kernel::plane_driver::request_admission::declared_groups(&block, &["/g/*"], &[])
        .err()
        .map(|why| {
            why.split_once(": ")
                .map_or(why.as_str(), |(_, why)| why)
                .to_owned()
        })
}

/// THE ONE MEMBER SHAPE (ROOT-TERM-CUT; DESIGN E16): each group of `paths`' plane is written as every
/// plane's group is read. A member written with the legacy member key (`{<key>: <x>, ..}`, the 1.5.5 spelling) becomes
/// `{name: <x>, ..}` in place, its other keys as written. A group the one reader refuses (its
/// `members` no list, a member naming no entry, a tier that is neither a word nor a `u32`) is one 1.5.5 skipped
/// without a word: the upgrade removes it and says so, and the boot is never refused for it.
fn member_shape(root: &mut Pairs, paths: &GroupPaths, report: &mut Vec<String>) {
    use busbar_contract::member_set::{MEMBER_NAME_KEY, SET_MEMBERS_KEY};
    use busbar_contract::section::PLANE_RESERVED_WORDS;
    let term = paths.term.as_str();
    let legacy_key = paths.legacy_member_key.as_deref();
    let Some(Value::Map(block)) = root.get_key_mut(term) else {
        return;
    };
    let parents: Vec<Vec<String>> = paths
        .groups
        .iter()
        .filter_map(|pointer| pointer_parent(pointer))
        .collect();
    let registrations: Vec<Vec<String>> = paths
        .upstreams
        .iter()
        .filter_map(|pointer| pointer_parent(pointer))
        .collect();
    for parent in &parents {
        let Some(entries) = mapping_at_mut(block, parent) else {
            continue;
        };
        let leads_to_registrations = |name: &str| {
            registrations.iter().any(|registration| {
                registration.len() > parent.len()
                    && registration.starts_with(parent)
                    && registration[parent.len()] == name
            })
        };
        let mut dropped: Vec<(String, String)> = Vec::new();
        for (name, entry) in entries.iter_mut() {
            let Some(name) = name.as_str() else { continue };
            if (parent.is_empty() && PLANE_RESERVED_WORDS.contains(&name))
                || leads_to_registrations(name)
                || entry.get(SET_MEMBERS_KEY).is_none()
            {
                continue;
            }
            let mut path: Vec<&str> = vec![term];
            path.extend(parent.iter().map(String::as_str));
            path.push(name);
            let at = shown(&path);
            let mut renamed = false;
            if let Some(Value::Array(members)) = entry.get_mut(SET_MEMBERS_KEY) {
                for member in members.iter_mut() {
                    let Some(fields) = member.as_mapping_mut() else {
                        continue;
                    };
                    let Some(legacy_key) = legacy_key else {
                        continue;
                    };
                    if fields.contains_key(MEMBER_NAME_KEY)
                        || !fields.get_key(legacy_key).is_some_and(Value::is_string)
                    {
                        continue;
                    }
                    for (key, _) in fields.iter_mut() {
                        if key.as_str() == Some(legacy_key) {
                            *key = Value::from(MEMBER_NAME_KEY);
                        }
                    }
                    renamed = true;
                }
            }
            if let Some(why) = group_refusal(name, entry) {
                dropped.push((name.to_owned(), format!("{at}: {}", escape_control(&why))));
                continue;
            }
            if let (true, Some(legacy_key)) = (renamed, legacy_key) {
                report.push(format!(
                    "{at}.{SET_MEMBERS_KEY}: each `{{{legacy_key}: <entry>}}` member is \
                     now `{{{MEMBER_NAME_KEY}: <entry>}}`, the one member shape every plane's \
                     group is read in; its other settings are as written"
                ));
            }
        }
        for (name, why) in dropped {
            remove_kept(entries, &name);
            report.push(format!(
                "WARNING {why}. The one group reader refuses this group and an upgraded \
                 configuration is never refused for a group 1.5.5 held, so the upgrade removed \
                 it; nothing else changed. Write it again in the shape `{SET_MEMBERS_KEY}: [<entry>, {{{MEMBER_NAME_KEY}: \
                 <entry>, tier: <n>}}]` to route over it"
            ));
        }
    }
}

/// A bare group `hooks:` entry naming a declared ordering word, in any plane block, becomes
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
    for term in &moves.terms {
        let adopted: Vec<&str> = moves
            .adopted
            .iter()
            .filter(|adopted| &adopted.term == term)
            .filter_map(|adopted| adopted.into.first().map(String::as_str))
            .collect();
        let Some(Value::Map(block)) = root.get_key_mut(term.as_str()) else {
            continue;
        };
        for (group, entry) in block.iter_mut() {
            let Some(group) = group.as_str() else {
                continue;
            };
            if RESERVED_BLOCK_KEYS.contains(&group) || adopted.contains(&group) {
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
                    escape_control(group),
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
fn write_carriers(
    root: &mut Pairs,
    keys: &KeysCarriers,
    report: &mut Vec<String>,
) -> Result<(), Refusal> {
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
            Value::Map(vec![(
                Value::from("module"),
                Value::from(keys.module.as_str()),
            )]),
        );
    }
    let entry = map_at(instances, name, false, &shown(&[AUTH_INSTANCES, name]))?;
    let settings = map_at(
        entry,
        "settings",
        false,
        &shown(&[AUTH_INSTANCES, name, "settings"]),
    )?;
    settings.insert_key(
        "carriers",
        Value::Array(
            keys.carriers
                .iter()
                .map(|c| Value::from(c.as_str()))
                .collect(),
        ),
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
