// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SELF-SERVE KEYS (MIGRATE-ON-BOOT §6 (4), r40). A 1.5.5 self-serve key has no `idp_subject`,
//! `idp_provider` or `binding_mode` (v1.5.5 `store.rs:73-117`): 1.5.5 found it by its id alone,
//! derived from the subject and an epoch under the signing key. R0 converts each such row as it
//! writes it, so the subject's next self-serve login resolves the same key, its usage and audit
//! still attributed to the same id.

use busbar_contract::records::{ScopeRef, VirtualKey};

use super::SelfKeys;

/// The group prefix of a 1.5.5 self-serve key.
const GROUP_PREFIX: &str = "user:";
/// The name 1.5.5 gave a self-serve key, around its subject.
const NAME_PREFIX: &str = "self-serve key (";
/// The binding mode a verified self-serve key is carried under.
const USER_BOUND: &str = "user-bound";
/// The epochs tried after the key's own marker: 1.5.5's rotate and revoke wrote a random
/// generation (`state.rs:191, 1277`), so the epoch a key was minted under is not always its own.
const EPOCH_PROBE: u64 = 256;
/// The built-in chain member that verifies Busbar's own keys: it mints no self-serve key.
const BUILT_IN_KEYS: &str = "keys";

/// What [`convert`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Not a self-serve-looking key: carried unchanged.
    NotSelf,
    /// Converted already (a resumed run): left as is.
    Converted,
    /// Its id is its subject's at some epoch: now `idp_subject` = the subject, `user-bound`.
    Verified,
    /// It looks self-serve but its id is not its subject's (no signing key, a rotated seed, a
    /// random id in a `user:` group, or an epoch past the probe): carried with its 1.5.5 shape and
    /// counted (`self_keys_unverified`).
    Unverified,
}

/// The subject a 1.5.5 key names: its `user:` group, else its `self-serve key (<sub>)` name (an
/// admin's `update_key` changes only `enabled` and `group`, so a moved key still names it).
#[must_use]
pub fn candidate(key: &VirtualKey) -> Option<&str> {
    key.group
        .as_deref()
        .and_then(|group| group.strip_prefix(GROUP_PREFIX))
        .or_else(|| {
            key.name
                .strip_prefix(NAME_PREFIX)
                .and_then(|rest| rest.strip_suffix(')'))
        })
        .filter(|sub| !sub.is_empty())
}

/// The epoch in a `binding:<id>:<e>` marker, when it is the key's own.
fn marker_epoch(key: &VirtualKey) -> Option<u64> {
    let rest = key.generation_hash.strip_prefix("binding:")?;
    let (id, epoch) = rest.rsplit_once(':')?;
    (id == key.id).then(|| epoch.parse().ok()).flatten()
}

/// KEY ACCESS = DENY BY DEFAULT (owner, the architecture rulings §7): a 1.6.0 key with no grant
/// reaches nothing, and a 1.5.5 key with no grant reached every group (v1.5.5 `scope_allowed`:
/// `None` = all; one plane was its only kind). Such a key is carried with a grant of `["*"]`,
/// the same reach; a stated list (`[]` included) is kept exactly, and no other kind is granted.
/// `grant_kind` is the stored scope kind of a 1.5.5 grant (the only kind 1.5.5 judged): the scope
/// kind the plane declaring the 1.5.5 shapes states, the same one the KEY row reader writes the
/// row's grant under, never a literal of core's. `true` when the grant was written.
pub fn keep_group_reach(key: &mut VirtualKey, grant_kind: &str) -> bool {
    if key.allowed_scopes.is_some() {
        return false;
    }
    key.allowed_scopes = Some(vec![ScopeRef::of(grant_kind, "*")]);
    true
}

/// MIG-RENAME-GRANTS: the key's group grant after the groups the planes' migrate renamed
/// (`(1.5.5 name, written name)`, as the settled document's role bindings are rewritten): a grant of
/// the 1.5.5 name grants the written name, a grant of a written name (which named no 1.5.5 group) is
/// removed, every other scope is kept as written. A key with no grant (every group) is untouched.
/// `grant_kind` as [`keep_group_reach`] takes it. `true` when the grant changed.
pub fn rename_group_grants(
    key: &mut VirtualKey,
    grant_kind: &str,
    renamed: &[(String, String)],
) -> bool {
    let Some(scopes) = key.allowed_scopes.as_mut() else {
        return false;
    };
    let groups: Vec<&str> = scopes
        .iter()
        .filter(|scope| scope.kind == grant_kind)
        .map(|scope| scope.value.as_str())
        .collect();
    let Some(after) = crate::renamed_groups::grant_after(&groups, renamed) else {
        return false;
    };
    let mut written = after.into_iter();
    let mut kept: Vec<ScopeRef> = Vec::with_capacity(scopes.len());
    for scope in scopes.drain(..) {
        if scope.kind != grant_kind {
            kept.push(scope);
        } else if let Some(name) = written.next() {
            kept.push(ScopeRef::of(grant_kind, name));
        }
    }
    kept.extend(written.map(|name| ScopeRef::of(grant_kind, name)));
    *scopes = kept;
    true
}

/// The one identity provider the configuration `text` could mint a self-serve key through, by name,
/// or `None` when it names none or several (or does not parse). 1.5.5 minted one through the token
/// exchange, for a principal its data chain (`auth.chain`) identified, and through hosted sign-in,
/// for a provider with a `browser_login` block; a provider named only in `auth.admin_auth` and the
/// built-in `keys` mint none. The 1.6.0 document keeps all three, so either shape answers the same.
/// Several (or an unreadable document) answer `None`: the migrator cannot say whose a binding was.
#[must_use]
pub fn sole_self_key_provider(text: &str) -> Option<String> {
    use busbar_contract::yaml::{Value, ValueExt};
    let doc: Value = busbar_contract::yaml::from_str(text).ok()?;
    let chain: Vec<&str> = doc
        .get("auth")
        .and_then(|auth| auth.get("chain"))
        .and_then(ValueExt::as_sequence)
        .map(|names| names.iter().filter_map(ValueExt::as_str).collect())
        .unwrap_or_default();
    let mut minting = doc
        .get("identity-providers")
        .and_then(ValueExt::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(name, def)| {
            let name = name.as_str()?;
            let hosted = def
                .get("browser_login")
                .is_some_and(|login| !login.is_null());
            (name != BUILT_IN_KEYS && (hosted || chain.contains(&name))).then_some(name)
        });
    let sole = minting.next()?;
    minting.next().is_none().then(|| sole.to_owned())
}

/// Convert one KEY row in place: its 1.5.5 group reach kept ([`keep_group_reach`]), then a
/// self-serve key resolved (`grant_kind` as [`keep_group_reach`] takes it). Idempotent: a
/// converted row has `idp_subject`.
pub fn convert(key: &mut VirtualKey, grant_kind: &str, self_keys: Option<SelfKeys<'_>>) -> Verdict {
    keep_group_reach(key, grant_kind);
    if key.idp_subject.is_some() {
        return Verdict::Converted;
    }
    let Some(sub) = candidate(key).map(str::to_owned) else {
        return Verdict::NotSelf;
    };
    let Some(SelfKeys {
        id: derive,
        provider,
    }) = self_keys
    else {
        return Verdict::Unverified;
    };
    let verified = marker_epoch(key)
        .into_iter()
        .chain(0..=EPOCH_PROBE)
        .any(|epoch| derive(&sub, epoch) == key.id);
    if !verified {
        return Verdict::Unverified;
    }
    key.idp_subject = Some(sub);
    key.binding_mode = Some(USER_BOUND.to_owned());
    // The one provider the configuration could mint through, else none: the first token exchange
    // of the subject then adopts the binding, audited (BUSBAR-4072).
    key.idp_provider = provider.map(str::to_owned);
    Verdict::Verified
}
