// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3): the one judgement of a caller's grant, identical for every plane.
//! The admission walk and the ENTITLE answer both judge through [`Grants::permits`], so the
//! two cannot disagree. Core names no kind: a kind is whatever the route or the plane declares.
//!
//! The rule: KEY ACCESS IS DENY BY DEFAULT (architecture rule 7). A key or role binding reaches only
//! the kinds it is granted. Per plane (`allowed_<root term>`, the root term as the plane declares it,
//! never pluralised by core; it grants every kind that plane declares): a list is those items, `["*"]` is every
//! item of that kind, `[]` or absent is none. A grant that states no list at all reaches nothing,
//! and a kind a plane declares later is reachable by no existing grant until it is granted.
//! `*` is legal only as the sole member of a kind's list: a list mixing it with names states
//! nothing anybody can be held to, and grants nothing of that kind. Across a principal's granting
//! roles the union is per kind ([`union`]). An empty kind or item, a kind nobody declared, and an
//! admin credential (it carries no data-plane grant) are refused. Nothing here defaults to allow.

use busbar_contract::records::{ScopeRef, VirtualKey};

/// The member that grants every item of its kind, when it is the kind's only member.
pub const ALL_ITEMS: &str = "*";

/// One principal's grant, as stated: `None` (no list at all) and `Some([])` both reach nothing.
#[derive(Clone, Copy, Debug)]
pub struct Grants<'k> {
    scopes: &'k [ScopeRef],
    admin: bool,
}

impl<'k> Grants<'k> {
    /// The grant `key` states.
    #[must_use]
    pub fn of(key: &'k VirtualKey) -> Self {
        Self {
            scopes: key.allowed_scopes.as_deref().unwrap_or_default(),
            admin: key.admin.is_some(),
        }
    }

    /// The grant a stated list makes (`None` = no list = nothing).
    #[must_use]
    pub fn stated(scopes: Option<&'k [ScopeRef]>) -> Self {
        Self {
            scopes: scopes.unwrap_or_default(),
            admin: false,
        }
    }

    /// Whether the grant reaches `item` of `kind`.
    #[must_use]
    pub fn permits(&self, kind: &str, item: &str) -> bool {
        if self.admin || kind.is_empty() || item.is_empty() {
            return false;
        }
        match self.kind(kind) {
            Reach::All => true,
            Reach::Listed => self.of_kind(kind).any(|stated| stated == item),
            Reach::None => false,
        }
    }

    /// Whether the grant reaches every item of `kind` (`["*"]` alone): what an item outside any
    /// named group, such as a lane in no member set, is judged by.
    #[must_use]
    pub fn reaches_every(&self, kind: &str) -> bool {
        !self.admin && !kind.is_empty() && matches!(self.kind(kind), Reach::All)
    }

    /// Whether the grant reaches any item of `kind` at all: what is judged before the plane
    /// names the item. Necessary, never sufficient: the item is judged by [`Self::permits`].
    #[must_use]
    pub fn holds_kind(&self, kind: &str) -> bool {
        !self.admin && !kind.is_empty() && !matches!(self.kind(kind), Reach::None)
    }

    /// Whether the grant reaches an item of `kind` that `held` names, judged before the plane
    /// names the item (DESIGN-REFINE GS-1): `["*"]` reaches every item; a list reaches one only
    /// where `held` names at least one listed item, so a list naming none of them reaches nothing
    /// whatever the request asks for. Necessary, never sufficient, like [`Self::holds_kind`].
    #[must_use]
    pub fn reaches_any(&self, kind: &str, held: impl Fn(&str) -> bool) -> bool {
        if self.admin || kind.is_empty() {
            return false;
        }
        match self.kind(kind) {
            Reach::All => true,
            Reach::Listed => self.of_kind(kind).any(held),
            Reach::None => false,
        }
    }

    /// What the grant reaches of `kind`.
    fn kind(&self, kind: &str) -> Reach {
        let (mut names, mut all) = (0usize, false);
        for stated in self.of_kind(kind) {
            names += 1;
            all |= stated == ALL_ITEMS;
        }
        match (names, all) {
            (0, _) => Reach::None,
            (1, true) => Reach::All,
            // `*` beside other names: not a grant anybody can be held to.
            (_, true) => Reach::None,
            (_, false) => Reach::Listed,
        }
    }

    fn of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'k str> + 'a {
        self.scopes
            .iter()
            .filter(move |stated| stated.kind == kind)
            .map(|stated| stated.value.as_str())
    }
}

#[derive(Clone, Copy)]
enum Reach {
    All,
    Listed,
    None,
}

/// Whether `key` holds the grant of `item`, of the resource kind `kind` a route declares. A route
/// that declares no kind (`None`) names nothing a grant can reach, so it approves no key.
#[must_use]
pub fn approves(key: &VirtualKey, kind: Option<&str>, item: &str) -> bool {
    kind.is_some_and(|kind| Grants::of(key).permits(kind, item))
}

/// Whether `key` holds any grant of `kind` ([`Grants::holds_kind`]).
#[must_use]
pub fn holds_kind(key: &VirtualKey, kind: &str) -> bool {
    Grants::of(key).holds_kind(kind)
}

/// Whether `key` holds any grant of any of `kinds`.
#[must_use]
pub fn holds_any_kind(key: &VirtualKey, kinds: &[Box<str>]) -> bool {
    let grants = Grants::of(key);
    kinds.iter().any(|kind| grants.holds_kind(kind))
}

/// ENTITLE's question `<kind>:<item>`, answered by [`Grants::permits`]. A question not of that
/// shape, or naming a kind `declared` does not hold, is no.
#[must_use]
pub fn entitles(key: &VirtualKey, grant: &str, declared: impl Fn(&str) -> bool) -> bool {
    grant
        .split_once(':')
        .is_some_and(|(kind, item)| declared(kind) && Grants::of(key).permits(kind, item))
}

/// Whether a stated list is well formed: no kind's list mixes `*` with names. A grant that is not
/// is refused where it is written; at Approve it grants nothing of that kind.
#[must_use]
pub fn well_formed(scopes: &[ScopeRef]) -> bool {
    scopes.iter().all(|stated| {
        stated.value != ALL_ITEMS || scopes.iter().filter(|s| s.kind == stated.kind).count() == 1
    })
}

/// The union of a principal's granting roles' grants, per kind: each kind reaches what any role
/// reaches of it (`*` from one role stands alone for its kind). A role that states no list, or a
/// malformed list for a kind, adds nothing for it.
#[must_use]
pub fn union<'g>(roles: impl IntoIterator<Item = Option<&'g [ScopeRef]>>) -> Vec<ScopeRef> {
    let mut union: Vec<ScopeRef> = Vec::new();
    for role in roles.into_iter().flatten() {
        let grants = Grants::stated(Some(role));
        for stated in role {
            if union
                .iter()
                .any(|u| u.kind == stated.kind && u.value == ALL_ITEMS)
            {
                continue;
            }
            match grants.kind(&stated.kind) {
                Reach::All => {
                    union.retain(|u| u.kind != stated.kind);
                    union.push(ScopeRef {
                        kind: stated.kind.clone(),
                        value: ALL_ITEMS.to_owned(),
                    });
                }
                Reach::Listed if !union.contains(stated) => union.push(stated.clone()),
                Reach::Listed | Reach::None => {}
            }
        }
    }
    union
}

/// The prefix of every grant field.
const GRANT_FIELD_PREFIX: &str = "allowed_";

/// The grant field `kind` is written under: `allowed_<root term>`, the root term exactly as the
/// plane that declares `kind` states it, never pluralised by core. `planes` are the declarations
/// as `(root term, scope kinds)`. A kind no plane declares has no field, so it can never be granted.
#[must_use]
pub fn grant_field_in<'d>(
    planes: impl IntoIterator<Item = (&'d str, &'d [&'d str])>,
    kind: &str,
) -> Option<String> {
    planes
        .into_iter()
        .find(|(term, kinds)| !term.is_empty() && kinds.contains(&kind))
        .map(|(term, _)| format!("{GRANT_FIELD_PREFIX}{term}"))
}

/// The kinds a grant field grants: every scope kind of the plane whose root term the field names
/// after `allowed_`, exactly (a plane granting at more than one granularity, as a plane granting a
/// server and each of its entries, is granted at each by its one list). Anything else (another spelling, an
/// unknown term, an empty term) names no kind.
#[must_use]
pub fn grant_kinds_in<'d>(
    planes: impl IntoIterator<Item = (&'d str, &'d [&'d str])>,
    field: &str,
) -> Option<&'d [&'d str]> {
    let term = field.strip_prefix(GRANT_FIELD_PREFIX)?;
    planes
        .into_iter()
        .find(|(declared, kinds)| !term.is_empty() && *declared == term && !kinds.is_empty())
        .map(|(_, kinds)| kinds)
}

/// The first kind a grant field grants (see [`grant_kinds_in`]).
#[must_use]
pub fn grant_kind_in<'d>(
    planes: impl IntoIterator<Item = (&'d str, &'d [&'d str])>,
    field: &str,
) -> Option<&'d str> {
    grant_kinds_in(planes, field).and_then(|kinds| kinds.first().copied())
}

/// The grant field of the plane whose root term is `term`: `allowed_<term>`, the term exactly as the
/// plane states it. An empty term names no field.
#[must_use]
pub fn grant_field_of_term(term: &str) -> Option<String> {
    (!term.is_empty()).then(|| format!("{GRANT_FIELD_PREFIX}{term}"))
}

/// The root terms the loaded plane images describe, each with the scope kinds its routes state and
/// the kinds it checks grants under, in that order: what a MIN-3 plane declares instead of a
/// registry entry. Additive for the process, as the kinds are (`port_routes`).
static DESCRIBED: std::sync::RwLock<Vec<(&'static str, &'static [&'static str])>> =
    std::sync::RwLock::new(Vec::new());

/// How many times the declared grant kinds have changed: [`DESCRIBED`], or the process plane list
/// a grant also reads its kinds from (`plane_driver::registry`, replaced whole by a publication of
/// the registered or described planes, which can add a kind or take one away). A grant read before
/// a change may differ from one read after it, so what is computed from the declared kinds is kept
/// only for the epoch it was computed in (`state::bound_keys`). Advanced after each change is in
/// place ([`advance_described_epoch`]).
static DESCRIBED_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The epoch of the declared grant kinds now (see [`DESCRIBED_EPOCH`]): read it BEFORE reading
/// the kinds, and a later reading that differs means they may have changed since.
#[must_use]
pub fn described_epoch() -> u64 {
    DESCRIBED_EPOCH.load(std::sync::atomic::Ordering::Acquire)
}

/// Mark the declared grant kinds changed. Called by every writer of a source of the kinds, AFTER
/// its change is in place: a reader that sees the new epoch then reads the new kinds, and one that
/// read the old epoch keeps what it computed only under the old one.
pub(crate) fn advance_described_epoch() {
    DESCRIBED_EPOCH.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// Record that the plane whose root term is `term` declares `kinds`: from then on its grant is
/// named `allowed_<term>` and grants those kinds. A term already recorded gains the kinds it did
/// not yet have, after its own. A term or kind list that is empty records nothing.
pub fn declare_root_term<'a>(term: &str, kinds: impl IntoIterator<Item = &'a str>) {
    let kinds: Vec<&str> = kinds.into_iter().filter(|kind| !kind.is_empty()).collect();
    if term.is_empty() || kinds.is_empty() {
        return;
    }
    let mut described = DESCRIBED
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let held = described.iter().position(|(declared, _)| *declared == term);
    let mut merged: Vec<&'static str> = held.map_or_else(Vec::new, |at| described[at].1.to_vec());
    let before = merged.len();
    for kind in kinds {
        if !merged.contains(&kind) {
            let leaked: &'static str = Box::leak(Box::<str>::from(kind));
            merged.push(leaked);
        }
    }
    if held.is_some() && merged.len() == before {
        return;
    }
    let merged: &'static [&'static str] = merged.leak();
    match held {
        Some(at) => described[at].1 = merged,
        None => {
            let term: &'static str = Box::leak(Box::<str>::from(term));
            described.push((term, merged));
        }
    }
    advance_described_epoch();
}

/// The loaded planes' declarations, `(root term, scope kinds)`: the registered planes, then the planes
/// the loaded images describe. Core adds none of its own: with no plane loaded, no field names a grant.
fn declared_planes() -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    let described = DESCRIBED
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    crate::plane_driver::registry::plane_decls()
        .iter()
        .map(|decl| {
            (
                decl.declaration.config_section,
                decl.declaration.scope_kinds,
            )
        })
        .chain(described)
}

/// Every grant field a loaded plane names (`allowed_<root term>` of each plane declaring a kind), once
/// each, in declaration order: the grants a key view states, `[]` where the key holds none of them.
#[must_use]
pub fn grant_fields() -> Vec<String> {
    let mut fields: Vec<String> = Vec::new();
    for (term, kinds) in declared_planes() {
        if kinds.is_empty() {
            continue;
        }
        if let Some(field) = grant_field_of_term(term) {
            if !fields.contains(&field) {
                fields.push(field);
            }
        }
    }
    fields
}

/// The kinds the fallback plane's grant grants (`allowed_<its root term>`): the kinds core's own member
/// set table is granted under. The fallback plane is the one [`fallback_key`] names; with no plane
/// registered, the first plane a loaded image describes. `None` with no plane loaded at all: then no
/// member set of core's table can be granted.
///
/// [`fallback_key`]: crate::plane_driver::dispatch::fallback_key
#[must_use]
pub fn fallback_grant_kinds() -> Option<&'static [&'static str]> {
    let term = match crate::plane_driver::registry::plane_decl_for(
        crate::plane_driver::dispatch::fallback_key(),
    ) {
        Some(decl) => decl.declaration.config_section,
        None => DESCRIBED
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .first()
            .map(|(term, _)| *term)?,
    };
    grant_kinds(&grant_field_of_term(term)?)
}

/// [`grant_field_in`] over the loaded planes: the one place a grant field is named.
#[must_use]
pub fn grant_field(kind: &str) -> Option<String> {
    grant_field_in(declared_planes(), kind)
}

/// [`grant_kinds_in`] over the loaded planes: the one place a grant field is read back.
#[must_use]
pub fn grant_kinds(field: &str) -> Option<&'static [&'static str]> {
    grant_kinds_in(declared_planes(), field)
}
