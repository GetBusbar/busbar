// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Approve (ONE-PATH step 3): the one judgement of a caller's grant, identical for every plane.
//! The admission walk and the ENTITLE answer both judge through [`Grants::permits`], so the
//! two cannot disagree. Core names no kind: a kind is whatever the route or the plane declares.
//!
//! The rule (GRANT-SCOPE):
//! 1. A grant that states no `allowed_<kind>s` member at all is **unscoped**: every item of every
//!    kind, including a kind a plane declares after the grant was written.
//! 2. A grant that states any member (an empty list counts) is **scoped**. Per kind: a list is
//!    those items, `["*"]` is every item of that kind, `[]` is none, and a kind it does not state
//!    is none. A scoped grant never gains a kind because a plugin was installed.
//! 3. `*` is legal only as the sole member of a kind's list; a list mixing it with names states
//!    nothing that can be trusted, and grants nothing of that kind.
//! 4. Across a principal's granting roles the union is per kind; an unscoped role widens the
//!    union to everything ([`union`]).
//!
//! Never default-allow: an empty kind or item, a kind nobody declared, and an admin credential
//! (it carries no data-plane grant) are refused.

use busbar_contract::records::{ScopeRef, VirtualKey};

/// The member that grants every item of its kind, when it is the kind's only member.
pub const ALL_ITEMS: &str = "*";

/// One principal's grant, as stated: `None` is unscoped, `Some(list)` is scoped to the list.
#[derive(Clone, Copy, Debug)]
pub struct Grants<'k> {
    scopes: Option<&'k [ScopeRef]>,
    admin: bool,
}

impl<'k> Grants<'k> {
    /// The grant `key` states.
    #[must_use]
    pub fn of(key: &'k VirtualKey) -> Self {
        Self {
            scopes: key.allowed_scopes.as_deref(),
            admin: key.admin.is_some(),
        }
    }

    /// The grant a stated scope list makes (`None` = unscoped).
    #[must_use]
    pub fn stated(scopes: Option<&'k [ScopeRef]>) -> Self {
        Self {
            scopes,
            admin: false,
        }
    }

    /// Whether the grant states any member at all.
    #[must_use]
    pub fn scoped(&self) -> bool {
        self.scopes.is_some()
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
        if self.scopes.is_none() {
            return Reach::All;
        }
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
            .unwrap_or_default()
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

/// Whether `key` holds the grant of `item`, of the resource kind `kind` a route declares; a
/// route that declares no kind (`None`) admits only an unscoped grant.
#[must_use]
pub fn approves(key: &VirtualKey, kind: Option<&str>, item: &str) -> bool {
    let grants = Grants::of(key);
    match kind {
        Some(kind) => grants.permits(kind, item),
        None => key.admin.is_none() && !grants.scoped(),
    }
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

/// Whether a stated scope list is well formed: no kind's list mixes `*` with names. A grant
/// that is not is refused where it is written; at Approve it grants nothing of that kind.
#[must_use]
pub fn well_formed(scopes: &[ScopeRef]) -> bool {
    scopes.iter().all(|stated| {
        stated.value != ALL_ITEMS || scopes.iter().filter(|s| s.kind == stated.kind).count() == 1
    })
}

/// The union of a principal's granting roles' grants, per kind: any unscoped role makes the
/// union unscoped; otherwise each kind reaches what any role reaches of it (`*` from one role
/// stands alone for its kind).
#[must_use]
pub fn union<'g>(roles: impl IntoIterator<Item = Option<&'g [ScopeRef]>>) -> Option<Vec<ScopeRef>> {
    let mut union: Vec<ScopeRef> = Vec::new();
    for role in roles {
        let role = role?;
        let grants = Grants::stated(Some(role));
        for stated in role {
            let all = matches!(grants.kind(&stated.kind), Reach::All);
            let held = union
                .iter()
                .any(|u| u.kind == stated.kind && u.value == ALL_ITEMS);
            if held {
                continue;
            }
            if all {
                union.retain(|u| u.kind != stated.kind);
                union.push(ScopeRef {
                    kind: stated.kind.clone(),
                    value: ALL_ITEMS.to_owned(),
                });
            } else if !matches!(grants.kind(&stated.kind), Reach::None) && !union.contains(stated) {
                union.push(stated.clone());
            }
        }
    }
    Some(union)
}
