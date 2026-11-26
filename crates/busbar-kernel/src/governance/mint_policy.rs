// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND;

pub fn apply_mint_ttl_ceiling(
    requested_ttl_secs: u64,
    explicit: bool,
    ceiling_secs: Option<u64>,
) -> Result<u64, String> {
    match ceiling_secs {
        None => Ok(requested_ttl_secs),
        Some(max) if requested_ttl_secs <= max => Ok(requested_ttl_secs),
        Some(max) if explicit => Err(crate::cold::governance::runtime::mint_policy_ttl_refusal(
            requested_ttl_secs,
            max,
        )),

        Some(max) => Ok(max),
    }
}

pub const DEFAULT_KEY_TTL_SECS: u64 = 90 * 86_400;

/// One role's RESOLVED mint ceiling (`auth.policy.mint_ceilings.<role>`), durations pre-parsed at
/// boot. All fields optional; a `None` is "no restriction from this role for that dimension".
///
/// The grant cap is kind-generic: a ceiling that caps grants allows only the scope kinds its grant
/// fields grant (each `allowed_<root term>`, named only by `plane_grants::grant`, granting every
/// kind that plane declares) and, under each, only the listed values; a kind it does not grant is
/// refused. Read through [`RoleCeiling::caps`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RoleCeiling {
    /// Longest TTL (secs) this role may mint. `None` = no per-role TTL cap (block cap still applies).
    pub max_ttl_secs: Option<u64>,
    /// The ceiling's grant fields, each `allowed_<root term>` with the values it allows. A field
    /// absent caps nothing through it; a field present (`[]` = none, a list = those) makes the
    /// ceiling cap grants, so a field naming no loaded plane allows no kind (fail closed). The
    /// caller-credential kind is capped under its own word, `allow_caller_credential`, and under no
    /// other field: a ceiling that does not state it allows none of that kind (BYOK K3).
    pub grants: std::collections::BTreeMap<String, Vec<String>>,
    /// Binding modes (wire spellings) this role may mint. `None` = no per-role mode restriction.
    pub binding_modes: Option<Vec<String>>,
}

impl RoleCeiling {
    /// Each scope kind this ceiling caps, with the values it allows under that kind: every kind each
    /// of its grant fields grants. Empty = the ceiling allows no kind.
    fn caps(&self) -> impl Iterator<Item = (&'static str, &[String])> {
        self.grants.iter().flat_map(|(field, list)| {
            let kinds: &'static [&'static str] =
                if field == crate::config::auth::ALLOW_CALLER_CREDENTIAL {
                    &[CALLER_CREDENTIAL_KIND]
                } else {
                    crate::plane_grants::grant::grant_kinds(field).unwrap_or_default()
                };
            kinds.iter().map(move |kind| (*kind, list.as_slice()))
        })
    }

    /// The values this ceiling allows under `kind` (through the grant field that names `kind`), or
    /// `None` when it does not grant the kind. The caller-credential kind (BYOK K3) is named by its one
    /// word, `allow_caller_credential`, and by no plane's field.
    fn cap(&self, kind: &str) -> Option<&[String]> {
        if kind == CALLER_CREDENTIAL_KIND {
            return self
                .grants
                .get(crate::config::auth::ALLOW_CALLER_CREDENTIAL)
                .map(Vec::as_slice);
        }
        crate::plane_grants::grant::grant_field(kind)
            .and_then(|field| self.grants.get(&field))
            .map(Vec::as_slice)
    }

    /// Whether this ceiling caps grants at all: it states any grant field.
    fn caps_grants(&self) -> bool {
        !self.grants.is_empty()
    }
}

/// The grant wildcard: `["*"]`, as the sole member of a kind's list, is every item of that kind.
pub const GRANT_ALL: &str = "*";

/// Whether one kind's cap allows `value`. Only a list that is exactly `["*"]` is the wildcard (it
/// allows every value, a requested `*` included); in any other list `*` is never a match, so a
/// mixed list (refused at validation) can never widen a ceiling, and a requested `*` (every item)
/// is allowed only by the wildcard.
fn cap_allows(list: &[String], value: &str) -> bool {
    match list {
        [only] if only == GRANT_ALL => true,
        _ => value != GRANT_ALL && list.iter().any(|a| a == value),
    }
}

/// The RESOLVED runtime mint policy (`auth.policy:`), built once at boot from [`AuthCfg`] and read on
/// every mint. The config half of the config-vs-store split, projected onto the App snapshot beside
/// `self_key_ttl_secs`. `Default` = the empty policy (no caps) ⇒ byte-identical pre-1.6.0 behavior.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MintPolicy {
    /// SELF-SERVE mint switch (`auth.policy.self_mint`). `None` ⇒ today's behavior (the `POST
    /// /auth/token` self-serve path is available whenever an IdP is configured); `Some(true)` makes
    /// that intent explicit; `Some(false)` DISABLES the self-serve mint path (the exchange refuses,
    /// 403). Read only by the self-serve exchange (`resolve_exchange`), never by the admin mint.
    pub self_mint: Option<bool>,
    /// Deployment-wide TTL ceiling (`auth.policy.max_ttl`). A hard cap: a per-role ceiling narrows
    /// BELOW it, never above it.
    pub block_max_ttl_secs: Option<u64>,
    /// Deployment-wide allowed binding modes (`auth.policy.binding_modes`, wire spellings). `None` =
    /// all modes allowed. Applies to every mint; a held role's list narrows it further.
    pub block_binding_modes: Option<Vec<String>>,
    /// Per-role ceilings (`auth.policy.mint_ceilings.<role>`).
    pub ceilings: std::collections::BTreeMap<String, RoleCeiling>,
    /// `auth.policy.delegated_mint`, resolved. `None` = nothing may delegate.
    pub delegated: Option<super::delegate_mint::DelegatedMintPolicy>,
}

pub struct MintRequest<'a> {
    pub roles: &'a [String],

    /// The requested scopes, every kind, each judged under its own kind's ceiling. `None` = an
    /// unbounded grant (every item of every kind), the form a caller still holding the old
    /// "omitted = all" grant scheme hands in. Access is deny by default (an absent grant field
    /// reaches nothing), so a grant core builds never is `None`; a `None` is refused under any
    /// grant-capped ceiling, fail closed.
    pub requested_scopes: Option<&'a [busbar_contract::records::ScopeRef]>,

    pub requested_ttl_secs: u64,

    pub explicit_ttl: bool,

    pub requested_mode: Option<&'a str>,
}

impl<'a> MintRequest<'a> {
    /// A mint request: the caller's roles, the requested scopes of every kind (`None` = an
    /// unbounded grant, refused under a grant-capped ceiling), the lifetime asked for and whether
    /// it was stated, and the binding mode.
    #[must_use]
    pub fn new(
        roles: &'a [String],
        requested_scopes: Option<&'a [busbar_contract::records::ScopeRef]>,
        requested_ttl_secs: u64,
        explicit_ttl: bool,
        requested_mode: Option<&'a str>,
    ) -> Self {
        Self {
            roles,
            requested_scopes,
            requested_ttl_secs,
            explicit_ttl,
            requested_mode,
        }
    }
}

/// What a refusal lists from the held role ceilings: their binding modes, the values one kind's
/// cap allows, or every kind's cap.
#[derive(Clone, Copy)]
enum Pick<'p> {
    Modes,
    Kind(&'p str),
    Grants,
}

/// The union (first-seen order, de-duplicated) of one list across the held role ceilings, rendered
/// `a, b, c` for a refusal message (every kind's cap: `kind [a, b], kind [c]`). Formats straight
/// from the policy; nothing is merged or copied.
struct HeldUnion<'p> {
    policy: &'p MintPolicy,
    roles: &'p [String],
    pick: Pick<'p>,
}

impl HeldUnion<'_> {
    fn held(&self) -> impl Iterator<Item = &RoleCeiling> {
        self.policy.held(self.roles)
    }

    /// The de-duplicated values of one list across the held ceilings, `a, b, c`.
    fn write_values(
        &self,
        f: &mut std::fmt::Formatter<'_>,
        list: impl Fn(&RoleCeiling) -> Option<&[String]>,
    ) -> std::fmt::Result {
        let items = || self.held().flat_map(|c| list(c).into_iter().flatten());
        let mut first = true;
        for (i, item) in items().enumerate() {
            if items().take(i).any(|seen| seen == item) {
                continue;
            }
            if !first {
                f.write_str(", ")?;
            }
            first = false;
            f.write_str(item)?;
        }
        Ok(())
    }
}

impl std::fmt::Display for HeldUnion<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.pick {
            Pick::Modes => self.write_values(f, |c| c.binding_modes.as_deref()),
            Pick::Kind(kind) => self.write_values(f, |c| c.cap(kind)),
            Pick::Grants => {
                let kinds = || self.held().flat_map(|c| c.caps().map(|(kind, _)| kind));
                let mut first = true;
                for (i, kind) in kinds().enumerate() {
                    if kinds().take(i).any(|seen| seen == kind) {
                        continue;
                    }
                    if !first {
                        f.write_str(", ")?;
                    }
                    first = false;
                    write!(f, "{kind} [")?;
                    self.write_values(f, |c| c.cap(kind))?;
                    f.write_str("]")?;
                }
                Ok(())
            }
        }
    }
}

/// A list rendered `a, b, c` for a refusal message.
struct Listed<'p>(&'p [String]);

impl std::fmt::Display for Listed<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Listed(list) = *self;
        for (i, item) in list.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(item)?;
        }
        Ok(())
    }
}

impl MintPolicy {
    pub fn from_auth(auth: Option<&crate::config::AuthCfg>) -> Self {
        crate::off_path::governance::runtime::mint_policy_from_auth(auth)
    }

    /// The ceilings of the roles the caller holds, read in place (a role without a ceiling adds none).
    fn held<'p>(&'p self, roles: &'p [String]) -> impl Iterator<Item = &'p RoleCeiling> + 'p {
        roles.iter().filter_map(|r| self.ceilings.get(r))
    }

    /// One list of the held ceilings, for a refusal message.
    fn union<'p>(&'p self, roles: &'p [String], pick: Pick<'p>) -> HeldUnion<'p> {
        HeldUnion {
            policy: self,
            roles,
            pick,
        }
    }

    pub fn check_mint(&self, req: &MintRequest<'_>) -> Result<u64, String> {
        // The effective role ceiling is the most permissive of the held ceilings: a dimension is
        // capped only when EVERY held ceiling caps it (one uncapped role lifts that cap), and then
        // the cap is the union / maximum across them. No held ceiling ⇒ no role cap at all.
        let any_held = self.held(req.roles).next().is_some();

        let role_ttl = if !any_held || self.held(req.roles).any(|c| c.max_ttl_secs.is_none()) {
            None
        } else {
            self.held(req.roles).filter_map(|c| c.max_ttl_secs).max()
        };
        let effective_max_ttl = match (self.block_max_ttl_secs, role_ttl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let ttl =
            apply_mint_ttl_ceiling(req.requested_ttl_secs, req.explicit_ttl, effective_max_ttl)?;

        // Grants, every kind alike: capped only when every held ceiling caps grants. Then the mint
        // must name its scopes, each of a kind some held ceiling names, with a value one of them
        // lists under that kind.
        if any_held && self.held(req.roles).all(RoleCeiling::caps_grants) {
            let Some(requested) = req.requested_scopes else {
                return Err(
                    crate::cold::governance::runtime::mint_policy_all_grants_refusal(
                        &self.union(req.roles, Pick::Grants),
                    ),
                );
            };
            for scope in requested {
                let kind = scope.kind.as_str();
                if !self.held(req.roles).any(|c| c.cap(kind).is_some()) {
                    return Err(crate::cold::governance::runtime::mint_policy_kind_refusal(
                        kind,
                        &self.union(req.roles, Pick::Grants),
                    ));
                }
                let allowed = self.held(req.roles).any(|c| {
                    c.cap(kind)
                        .is_some_and(|list| cap_allows(list, &scope.value))
                });
                if !allowed {
                    return Err(crate::cold::governance::runtime::mint_policy_value_refusal(
                        kind,
                        &scope.value,
                        &self.union(req.roles, Pick::Kind(kind)),
                    ));
                }
            }
        }
        // BYOK K3: the caller-credential grant is a kind whose ceiling is never "no cap". Under any
        // held ceiling, one that does not name `allow_caller_credential` caps it at none (the
        // ceiling stating no grant field included: that default does not extend to this kind), so
        // a held ceiling naming the set, or stating `["*"]`, is what allows it. A minter holding no
        // ceiling is not capped by one.
        if any_held {
            for scope in req
                .requested_scopes
                .into_iter()
                .flatten()
                .filter(|scope| scope.kind == CALLER_CREDENTIAL_KIND)
            {
                let allowed = self.held(req.roles).any(|c| {
                    c.cap(CALLER_CREDENTIAL_KIND)
                        .is_some_and(|list| cap_allows(list, &scope.value))
                });
                if !allowed {
                    return Err(crate::cold::governance::runtime::mint_policy_value_refusal(
                        CALLER_CREDENTIAL_KIND,
                        &scope.value,
                        &self.union(req.roles, Pick::Kind(CALLER_CREDENTIAL_KIND)),
                    ));
                }
            }
        }

        if let Some(mode) = req.requested_mode {
            if let Some(block) = self.block_binding_modes.as_deref() {
                if !block.iter().any(|m| m == mode) {
                    return Err(crate::cold::governance::runtime::mint_policy_mode_refusal(
                        mode,
                        &Listed(block),
                    ));
                }
            }
            let modes_capped = any_held && self.held(req.roles).all(|c| c.binding_modes.is_some());
            let held_allows = self.held(req.roles).any(|c| {
                c.binding_modes
                    .as_ref()
                    .is_some_and(|list| list.iter().any(|a| a == mode))
            });
            if modes_capped && !held_allows {
                return Err(crate::cold::governance::runtime::mint_policy_mode_refusal(
                    mode,
                    &self.union(req.roles, Pick::Modes),
                ));
            }
        }

        Ok(ttl)
    }
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "tests/mint_policy_tests.rs"]
mod mint_policy_tests;
