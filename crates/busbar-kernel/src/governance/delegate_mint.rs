// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The delegated-credential mint (A2 design v2 section 4): the one function `POST /auth/delegate`
//! and the plane CREDENTIAL Need op both call. A verified caller hands a strict subset of its own
//! authority to a short-lived signed `bbd_` token. The mint writes nothing to the store, takes no
//! identity claim and no identity lock: the token is the whole credential.
//!
//! Every rule reads the caller's [`VerifiedKeyAuthority`] (its key, the presented token's `exp`,
//! `aud` and generation, and for a delegate caller its own claims), never a caller-supplied claim.
//! Core names no plane: a scope kind is any kind a loaded plane declares
//! ([`crate::plane_grants::grant::grant_field`]).

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use busbar_contract::records::VirtualKey;

use super::current_credential::VerifiedKeyAuthority;
use super::delegate_token::{
    ChainLink, DelegateClaims, DelegateKeyset, DelegateMint, DelegateMintError, DelegateScopes,
    MintedDelegate, MAX_DELEGATE_CHAIN,
};
use super::mint_policy::MintPolicy;
use super::GovState;
use crate::config::{DelegatedMintCfg, DelegatedPrincipalsCfg};
use crate::plane_grants::grant::{Grants, ALL_ITEMS};

/// The most roots one node's mint-rate table tracks: the login limiter's per-node bound
/// ([`crate::auth::login_limits::node::MAX_TRACKED`]), the kernel's existing bound on a per-node
/// table keyed by a caller.
const RATE_TRACKED_MAX: usize = crate::auth::login_limits::node::MAX_TRACKED;

/// `auth.policy.delegated_mint`, resolved: durations parsed once. Present only when the block is
/// `enabled` and its durations parse (validation refuses anything else at boot), so an absent policy
/// is the one "delegated_mint disabled" answer everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedMintPolicy {
    /// Configured plane instances permitted to act for a bound caller.
    pub instances: std::collections::BTreeSet<String>,
    /// Who may delegate.
    pub principals: DelegatedPrincipalsCfg,
    /// `delegated_mint.max_ttl`, seconds. The mint also honours `auth.policy.max_ttl`.
    pub max_ttl_secs: u64,
    /// `delegated_mint.max_depth`: the longest chain, the new token included.
    pub max_depth: u32,
    /// `delegated_mint.require_ceiling`.
    pub require_ceiling: bool,
    /// `delegated_mint.max_ceiling_micros`.
    pub max_ceiling_micros: Option<u64>,
    /// `delegated_mint.rate.max`: mints per root key per window, per node.
    pub rate_max: u32,
    /// `delegated_mint.rate.window`, seconds.
    pub rate_window_secs: u64,
}

impl DelegatedMintPolicy {
    /// The runtime policy of `cfg`, or `None` when nothing may delegate (disabled, or a duration
    /// validation would have refused: fail closed).
    #[must_use]
    pub fn from_cfg(cfg: &DelegatedMintCfg) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let parse = |s: &str| crate::config::parse::parse_duration_secs(s).ok();
        Some(Self {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "config construction and reload only: one owned name per configured instance"
                )
            )]
            instances: cfg.instances.keys().cloned().collect(),
            principals: cfg.principals.clone(),
            max_ttl_secs: cfg.max_ttl.as_deref().and_then(parse)?,
            max_depth: cfg.max_depth,
            require_ceiling: cfg.require_ceiling,
            max_ceiling_micros: cfg.max_ceiling_micros,
            rate_max: cfg.rate.max,
            rate_window_secs: parse(&cfg.rate.window)?,
        })
    }

    /// Whether `key` (the root stored key) is one of `principals`: listed by id, in a listed group,
    /// or carrying every listed label. All empty admits nobody.
    fn admits(&self, key: &VirtualKey) -> bool {
        let p = &self.principals;
        p.ids.contains(&key.id)
            || key
                .group
                .as_deref()
                .is_some_and(|group| p.groups.iter().any(|g| g == group))
            || (!p.labels.is_empty()
                && p.labels
                    .iter()
                    .all(|(name, value)| key.labels.get(name) == Some(value)))
    }
}

/// How the caller reached the mint, as the HTTP route or the Need op established it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerOrigin {
    /// The credential's holder, presenting it on its own request.
    Direct,
    /// A ticket redemption.
    Ticket,
    /// A nested unit (a child unit spawned by a parent unit).
    NestedChild,
    /// A hook's child unit.
    HookChild,
}

/// The caller of one mint.
#[derive(Clone, Copy)]
pub struct MintCaller<'a> {
    /// The verified signed credential. `None`: a synthesized principal, which no key backs.
    pub authority: Option<&'a VerifiedKeyAuthority>,
    pub origin: CallerOrigin,
    /// The credential was presented sender-constrained (proof-of-possession): a bound token never yields a plain
    /// bearer delegate (the `/auth/token` exchange rule).
    pub sender_constrained: bool,
    /// `plugin:<instance>` when a plane mints through the Need op.
    pub via: Option<&'a str>,
}

/// What the caller asks for: `POST /auth/delegate`'s body.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRequest {
    /// Per plane-declared kind, the items asked for: explicit, non-empty, never `*`.
    pub scopes: DelegateScopes,
    pub ttl_secs: u64,
    /// When stated, must be the caller's own audience: a delegate never changes it.
    pub audience: Option<String>,
    pub spend_ceiling_micros: Option<u64>,
}

/// One mint refusal. [`Self::reason`] is the stable code a surface answers with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintRefusal {
    Disabled,
    ForeignAuthority,
    SynthesizedPrincipal,
    Ticket,
    ChildUnit,
    SenderConstrained,
    AdminKey,
    SubjectHeld,
    PrincipalNotAllowed,
    DepthExceeded,
    AudienceChanged,
    ScopeInvalid,
    ScopeNotHeld,
    TtlRefused,
    CeilingUnenforced,
    CallerExpired,
    RateLimited,
    RateTableFull,
    TooLarge,
    ClaimsRefused,
    RandomUnavailable,
}

impl MintRefusal {
    /// The stable reason, one per refusal.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Disabled => "delegated_mint disabled",
            Self::ForeignAuthority => "foreign authority",
            Self::SynthesizedPrincipal => "synthesized principal",
            Self::Ticket => "ticket",
            Self::ChildUnit => "nested or hook child",
            Self::SenderConstrained => "sender-constrained presentation",
            Self::AdminKey => "admin key",
            Self::SubjectHeld => "subject held",
            Self::PrincipalNotAllowed => "principal not allowed",
            Self::DepthExceeded => "delegation depth exceeded",
            Self::AudienceChanged => "audience change",
            Self::ScopeInvalid => "scope invalid",
            Self::ScopeNotHeld => "scope not held",
            Self::TtlRefused => "ttl refused",
            Self::CeilingUnenforced => "spend ceiling not enforced",
            Self::CallerExpired => "caller expired",
            Self::RateLimited => "rate limited",
            Self::RateTableFull => "rate table full",
            Self::TooLarge => "delegated token too large",
            Self::ClaimsRefused => "delegated token claims refused",
            Self::RandomUnavailable => "random source unavailable",
        }
    }
}

impl std::fmt::Display for MintRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl From<DelegateMintError> for MintRefusal {
    fn from(error: DelegateMintError) -> Self {
        match error {
            DelegateMintError::TooLarge => Self::TooLarge,
            DelegateMintError::InvalidClaims => Self::ClaimsRefused,
            DelegateMintError::Rng => Self::RandomUnavailable,
        }
    }
}

/// The mint rate: `delegated_mint.rate.max` mints per root key per `rate.window`, PER NODE, in
/// memory. Keyed by the ROOT key id, so delegating deeper never multiplies it. A node restart resets
/// it; across a fleet the bound is `rate x nodes`. The table holds at most [`RATE_TRACKED_MAX`]
/// roots: when full, roots whose window has ended are dropped (they hold no limit) and a new root
/// is refused if none had ended. A live entry is never evicted: that would reset its limit.
#[derive(Default)]
pub(crate) struct MintRate {
    windows: Mutex<foldhash::HashMap<String, (u64, u32)>>,
}

impl MintRate {
    /// Charge one mint to `root` at `now`, or refuse it.
    pub(super) fn charge(
        &self,
        root: &str,
        now: u64,
        max: u32,
        window: u64,
    ) -> Result<(), MintRefusal> {
        let ended = |start: u64| now >= start.saturating_add(window);
        let mut windows = self.windows.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((start, count)) = windows.get_mut(root) {
            if ended(*start) {
                (*start, *count) = (now, 0);
            }
            if *count >= max {
                return Err(MintRefusal::RateLimited);
            }
            *count += 1;
            return Ok(());
        }
        if windows.len() >= RATE_TRACKED_MAX {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "capped at RATE_TRACKED_MAX roots: the owned root is copied only for a root's first mint in its window, and the sweep runs only when the table holds RATE_TRACKED_MAX entries"
                )
            )]
            windows.retain(|_, (start, _)| !ended(*start));
            if windows.len() >= RATE_TRACKED_MAX {
                return Err(MintRefusal::RateTableFull);
            }
        }
        if max == 0 {
            return Err(MintRefusal::RateLimited);
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "capped at RATE_TRACKED_MAX roots: the owned root is copied only for a root's first mint in its window, and the sweep runs only when the table holds RATE_TRACKED_MAX entries"
            )
        )]
        windows.insert(root.to_owned(), (now, 1));
        Ok(())
    }
}

/// What the presented credential states, read from its [`VerifiedKeyAuthority`].
#[derive(Clone, Copy)]
struct Presented<'a> {
    /// The caller's key: the stored row, or for a delegate the effective key A2-VERIFY-USE builds.
    key: &'a VirtualKey,
    /// The presented token's `exp`.
    exp: u64,
    /// The presented token's audience.
    aud: Option<&'a str>,
    /// The root generation the presented token names.
    generation: Option<&'a str>,
    /// The caller's own delegate claims, when it is a delegate.
    delegate: Option<&'a DelegateClaims>,
    /// `plugin:<instance>` when a plane mints.
    via: Option<&'a str>,
}

impl<'a> Presented<'a> {
    fn of(authority: &'a VerifiedKeyAuthority, via: Option<&'a str>) -> Self {
        let delegate = authority.delegate();
        Self {
            key: authority.original_key(),
            exp: authority.expires_at(),
            aud: authority.audience(),
            generation: delegate.map_or_else(|| authority.generation(), |d| d.g.as_deref()),
            delegate,
            via,
        }
    }
}

impl GovState {
    /// Mint a delegated token for `caller` (design section 4). Writes nothing to the store and
    /// takes no identity claim; emits the `credential.delegate` audit row (never the token).
    /// `policy` is the App's resolved mint policy; `keyset` the deployment's delegate keyset.
    pub fn mint_delegate(
        &self,
        keyset: &DelegateKeyset,
        policy: &MintPolicy,
        caller: &MintCaller<'_>,
        request: &DelegateRequest,
        now: u64,
    ) -> Result<MintedDelegate, MintRefusal> {
        let delegated = policy.delegated.as_ref().ok_or(MintRefusal::Disabled)?;
        let authority = match (caller.origin, caller.authority) {
            (CallerOrigin::Ticket, _) => return Err(MintRefusal::Ticket),
            (CallerOrigin::NestedChild | CallerOrigin::HookChild, _) => {
                return Err(MintRefusal::ChildUnit)
            }
            (CallerOrigin::Direct, None) => return Err(MintRefusal::SynthesizedPrincipal),
            (CallerOrigin::Direct, Some(authority)) => authority,
        };
        if !authority.belongs_to(self) {
            return Err(MintRefusal::ForeignAuthority);
        }
        if caller.sender_constrained {
            return Err(MintRefusal::SenderConstrained);
        }
        self.mint_presented(
            keyset,
            policy.block_max_ttl_secs,
            delegated,
            Presented::of(authority, caller.via),
            request,
            now,
        )
    }

    fn mint_presented(
        &self,
        keyset: &DelegateKeyset,
        block_max_ttl_secs: Option<u64>,
        delegated: &DelegatedMintPolicy,
        presented: Presented<'_>,
        request: &DelegateRequest,
        now: u64,
    ) -> Result<MintedDelegate, MintRefusal> {
        let key = presented.key;
        if key.admin.is_some() {
            return Err(MintRefusal::AdminKey);
        }
        if self.key_subject_held(key) {
            return Err(MintRefusal::SubjectHeld);
        }
        if !delegated.admits(key) {
            return Err(MintRefusal::PrincipalNotAllowed);
        }
        let ancestors = presented.delegate.map_or(0, |d| d.ch.len() + 1);
        let depth_cap = usize::try_from(delegated.max_depth).unwrap_or(usize::MAX);
        if ancestors >= depth_cap || ancestors > MAX_DELEGATE_CHAIN {
            return Err(MintRefusal::DepthExceeded);
        }
        if request
            .audience
            .as_deref()
            .is_some_and(|asked| Some(asked) != presented.aud)
        {
            return Err(MintRefusal::AudienceChanged);
        }
        judge_scopes(key, presented.delegate, &request.scopes)?;
        let ttl_cap = block_max_ttl_secs.map_or(delegated.max_ttl_secs, |block| {
            block.min(delegated.max_ttl_secs)
        });
        if request.ttl_secs == 0 || request.ttl_secs > ttl_cap {
            return Err(MintRefusal::TtlRefused);
        }
        // No admission enforces a token ceiling until A2-CEILING: a token must not carry one.
        if delegated.require_ceiling || request.spend_ceiling_micros.is_some() {
            return Err(MintRefusal::CeilingUnenforced);
        }
        let exp = now
            .saturating_add(request.ttl_secs)
            .min(presented.exp)
            .min(key.expires_at.unwrap_or(u64::MAX));
        if exp <= now {
            return Err(MintRefusal::CallerExpired);
        }
        let ch: Vec<ChainLink> = presented.delegate.map_or_else(Vec::new, |d| {
            let mut ch = Vec::with_capacity(d.ch.len() + 1);
            ch.extend(d.ch.iter().cloned());
            ch.push(ChainLink {
                j: d.j.clone(),
                c: d.c,
            });
            ch
        });
        self.delegate_rate
            .charge(&key.id, now, delegated.rate_max, delegated.rate_window_secs)?;
        let minted = keyset.mint(&DelegateMint {
            sub: &key.id,
            g: presented.generation,
            ch: &ch,
            sc: &request.scopes,
            a: presented.aud,
            iat: now,
            exp,
            c: None,
            via: presented.via,
        })?;
        audit_mint(&key.id, &minted, &ch, &request.scopes, &presented, now);
        Ok(minted)
    }

    /// Whether the key's linked subject is held: a self-serve subject hold, or an offboarding hold
    /// of its identity provider (CA-5, as the `/auth/token` exchange checks).
    fn key_subject_held(&self, key: &VirtualKey) -> bool {
        key.idp_subject.as_deref().is_some_and(|subject| {
            self.subject_held(subject)
                || key
                    .idp_provider
                    .as_deref()
                    .is_some_and(|provider| crate::holds::held_now(provider, subject))
        })
    }
}

/// Each asked (kind, item) must be one the caller's key reaches ([`Grants::permits`]), of a kind a
/// loaded plane declares, never `*`, never empty; a delegate caller also only within its own `sc`.
fn judge_scopes(
    key: &VirtualKey,
    delegate: Option<&DelegateClaims>,
    scopes: &DelegateScopes,
) -> Result<(), MintRefusal> {
    if scopes.is_empty() {
        return Err(MintRefusal::ScopeInvalid);
    }
    let grants = Grants::of(key);
    for (kind, items) in scopes {
        if kind.is_empty()
            || items.is_empty()
            || crate::plane_grants::grant::grant_field(kind).is_none()
        {
            return Err(MintRefusal::ScopeInvalid);
        }
        let own = delegate.map(|d| d.sc.get(kind).map_or(&[][..], Vec::as_slice));
        for item in items {
            if item.is_empty() || item == ALL_ITEMS {
                return Err(MintRefusal::ScopeInvalid);
            }
            if !grants.permits(kind, item) || own.is_some_and(|own| !own.contains(item)) {
                return Err(MintRefusal::ScopeNotHeld);
            }
        }
    }
    Ok(())
}

/// The `sc_digest` a `credential.delegate` mint row carries: lowercase hex of
/// [`super::delegate_token::scope_digest`], the digest every audit record of a unit admitted on
/// the token seals in its delegate tail and publishes as `delegate_scope_digest`.
#[must_use]
pub fn sc_digest_hex(scopes: &DelegateScopes) -> String {
    hex::encode(super::delegate_token::scope_digest(scopes))
}

/// The `credential.delegate` row: who minted what, never the token. `sc_digest` is the digest
/// every audit record of a unit admitted on the token seals in its delegate tail.
fn audit_mint(
    root: &str,
    minted: &MintedDelegate,
    ch: &[ChainLink],
    scopes: &DelegateScopes,
    presented: &Presented<'_>,
    now: u64,
) {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
        )
    )]
    let kinds: BTreeMap<&str, usize> = scopes
        .iter()
        .map(|(kind, items)| (kind.as_str(), items.len()))
        .collect();
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
        )
    )]
    let chain: Vec<&str> = ch.iter().map(|link| link.j.as_str()).collect();
    let data = busbar_contract::json::json!({
        "root": root,
        "chain": chain,
        "kinds": kinds,
        "aud": presented.aud,
        "iat": now,
        "exp": minted.exp,
        "ceiling": None::<u64>,
        "via": presented.via,
        "sc_digest": sc_digest_hex(scopes),
    });
    crate::audit::auditlog::emit_row_at(
        crate::audit::auditlog::AuditRowInput {
            action: "credential.delegate".into(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
                )
            )]
            resource: format!("delegate:{}", minted.id),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
                )
            )]
            outcome: busbar_contract::vocab::OUTCOME_APPLIED.to_string(),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
                )
            )]
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_macros,
                    reason = "once per applied mint (not per request): the chain is at most MAX_DELEGATE_CHAIN ids and the scope kinds fit the minted token, which mint refuses above MAX_DELEGATE_TOKEN_BYTES"
                )
            )]
            principal: format!("key:{root}"),
            data: busbar_contract::json::to_string(&data)
                .ok()
                .and_then(|text| crate::audit_ring::AuditData::from_json(&text).ok())
                .unwrap_or_default(),
            ..Default::default()
        },
        now.saturating_mul(1000),
    );
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
#[path = "tests/delegate_mint_tests.rs"]
mod tests;
