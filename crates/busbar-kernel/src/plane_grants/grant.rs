// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3): the one judgement of a caller's grant, identical for every plane.
//! The admission walk and the ENTITLE answer both judge through [`Grants::permits`], so the
//! two cannot disagree. Core names no kind: a kind is whatever the route or the plane declares.
//!
//! The rule: KEY ACCESS IS DENY BY DEFAULT (ARCH-DECISIONS 7). A key or role binding reaches only
//! the kinds it is granted. Per kind (`allowed_<kind>s`): a list is those items, `["*"]` is every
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

    /// Whether the grant reaches any item of `kind` at all: what is judged before the plane
    /// names the item. Necessary, never sufficient: the item is judged by [`Self::permits`].
    #[must_use]
    pub fn holds_kind(&self, kind: &str) -> bool {
        !self.admin && !kind.is_empty() && !matches!(self.kind(kind), Reach::None)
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

/// The kind a grant field grants: the first scope kind of the plane whose root term the field
/// names after `allowed_`. Anything else (another spelling, an unknown term) names no kind.
#[must_use]
pub fn grant_kind_in<'d>(
    planes: impl IntoIterator<Item = (&'d str, &'d [&'d str])>,
    field: &str,
) -> Option<&'d str> {
    let term = field.strip_prefix(GRANT_FIELD_PREFIX)?;
    planes
        .into_iter()
        .find(|(declared, _)| !term.is_empty() && *declared == term)
        .and_then(|(_, kinds)| kinds.first().copied())
}

/// The loaded planes' declarations, `(root term, scope kinds)`.
fn declared_planes() -> impl Iterator<Item = (&'static str, &'static [&'static str])> {
    crate::plane_driver::registry::plane_decls()
        .iter()
        .map(|decl| {
            (
                decl.declaration.config_section,
                decl.declaration.scope_kinds,
            )
        })
}

/// [`grant_field_in`] over the loaded planes: the one place a grant field is named.
#[must_use]
pub fn grant_field(kind: &str) -> Option<String> {
    grant_field_in(declared_planes(), kind)
}

/// [`grant_kind_in`] over the loaded planes: the one place a grant field is read back.
#[must_use]
pub fn grant_kind(field: &str) -> Option<&'static str> {
    grant_kind_in(declared_planes(), field)
}
