// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request authentication chain (`anonymous`, built-in `keys`, and auth plugins) and key table custody.
//!
//! A presented credential rejected by its verifier terminates the walk immediately; core `bbk_` keys are never
//! shown to auth plugins. Unverified callers always receive [`UNVERIFIED`].

use crate::atrest::{AT_REST_INSTANCE, AT_REST_KIDS_KEY, AT_REST_KID_SCHEMA};
use crate::lock_of as locked;
use crate::store as st;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use busbar_config::Member;
use busbar_host::errors::Refusal;
use busbar_host::kinds::{Auth, AuthIn, Facts, Verdict};
use busbar_host::Image;
use busbar_plugin_sdk::codec::{hex_lower, push_hex_lower};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_plugin_sdk::secure::{SecureString, SecureVec};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};

/// Standard 401 response body for unverified callers.
pub const UNVERIFIED: &str =
    r#"{"error":{"code":"authentication_required","message":"authentication required"}}"#;
/// Standard 503 response body when an auth verifier is unavailable.
pub const VERIFIER_UNAVAILABLE: &str =
    r#"{"error":{"code":"unavailable","message":"service temporarily unavailable"}}"#;
/// `WWW-Authenticate` challenges for absent vs. rejected credentials (RFC 6750 §3.1).
pub const CHALLENGE: &[u8] = b"Bearer";
pub const CHALLENGE_REJECTED: &[u8] = b"Bearer error=\"invalid_token\"";

const BOOT_FATAL: u16 = 9007;
pub const EMPTY_CHAIN: &str =
    "auth.chain is empty: no verifier, so nobody could be admitted. To run an open relay, name \
     it: `chain: [anonymous]`, and grant it under `role_bindings.anonymous`";

// Fallback API-key header extraction order after `Authorization: Bearer`.
const KEY_FIELDS: [&str; 2] = [
    crate::frozen_customer_text::HEADER_API_KEY,
    crate::frozen_customer_text::HEADER_GOOG_API_KEY,
];
/// A core key's token prefix, and its id's.
pub const TOKEN_PREFIX: &str = "bbk_";
const KEY_ID_PREFIX: &str = "vk_";

/// One chain member, opened.
#[derive(Debug)]
pub enum Link {
    Anonymous,
    Keys,
    /// An auth plugin instance, under the chain's name for it; `operator`: its image states FB_OPERATOR (the operator
    /// credential).
    Plugin {
        name: String,
        auth: Arc<Auth>,
        operator: bool,
    },
}

/// A chain: its members in order. The default chain is `[anonymous]`.
#[derive(Debug)]
pub struct Chain(pub Vec<Link>);

impl Default for Chain {
    impl_one! { fn default() -> Self { Self(vec![Link::Anonymous]) } }
}

/// Who a verified caller is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Anonymous,
    /// A key of the key table: its id and its admin grant's scope (`full`, `read-only`), when it holds one.
    Key {
        id: String,
        admin: Option<String>,
        /// What its token was verified at.
        held: Held,
    },
    /// A delegated token (`bbd_`) standing on the key `id`: per grant kind, the names it narrows that key to. It is
    /// never an admin caller.
    Delegate {
        id: String,
        scopes: Vec<(String, Vec<String>)>,
        /// What it was verified at: its root's generation and the token's own expiry.
        held: Held,
        /// Its own id, then each ancestor's.
        ids: Vec<String>,
    },
    /// An identity an auth plugin verified: the chain's name for the plugin, the subject it named, and whether the
    /// plugin is the operator credential.
    Identity {
        provider: String,
        subject: String,
        operator: bool,
        /// The roles it holds (its ID_GROUPs): which of its provider's role bindings grant it.
        roles: Vec<String>,
        /// The replay claim its verdict states (the claim key, the seconds a replay is refused), claimed once the
        /// request is past every other refusal.
        replay: Option<(Vec<u8>, u64)>,
        /// Its verdict facts (VF_AUDIENCE, VF_BOUND, VF_LIVE_UNTIL, STRIP), judged against each route it reaches.
        facts: Facts,
    },
}

/// What the walk decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Verified(Principal),
    /// No member verified the caller; `presented`: a credential was presented (and refused).
    Unverified {
        presented: bool,
    },
    /// An auth verifier returned a structured HTTP challenge refusal (`CHALLENGE_STATUS` / `CHALLENGE_FIELD*` / `CHALLENGE_BODY?`).
    Challenged(busbar_plugin_sdk::host_side::codec::auth::ChallengeRefusal),
    /// A member could not judge: the walk fails closed.
    Unavailable,
    /// Live key disabled by operator (refused 403).
    Disabled,
}

/// A head's sender constraint (a token bound to a key is admitted only with a proof of possession of that key), as
/// the door that binds its tokens reads it before any verifier runs. Core names no scheme and no proof field: they
/// are the door's ([`SenderConstraint`]).
pub enum Constraint {
    /// No key-bound token and no proof-of-possession presentation: the chain judges the head as it always did.
    Unbound,
    /// A bound token whose proof was proven for this request, its proof spent: core alone admits it as the door's
    /// verified token, on a route bound to exactly its audience. No chain member is handed it.
    Proven(crate::pipeline::VerifiedToken),
    /// Never admitted (a bound token presented without its proof, a proof that did not verify): the one 401, with
    /// the door's `WWW-Authenticate` challenge.
    Refused(&'static [u8]),
    /// The store that judges the token or its proof did not answer: no verdict, answered as an unavailable verifier.
    Unavailable,
}

/// What reads a head's sender constraint ([`Constraint`]) before Authenticate: the door that binds the tokens it
/// issues to a key, or, where none is served, the door that refuses every head it cannot verify.
pub trait SenderConstraint {
    /// `head`'s constraint for `method` at `path` (as received: no query, no fragment).
    fn constraint<'a>(&'a self, method: &'a str, path: &'a str, head: Records<'a>) -> Reading<'a>;
}

/// A door's reading of one head's sender constraint ([`SenderConstraint::constraint`]), awaited before Authenticate.
pub type Reading<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Constraint> + 'a>>;

/// Response fields and optional short-circuit status collected from a chain's responders (`D_RESPONDER`)
/// and verified auth plugin `RSP_FIELD*` records.
#[derive(Debug, Default)]
pub struct Stamp {
    pub status: Option<u16>,
    answers: Vec<busbar_plugin_sdk::host_side::codec::auth::Responded>,
    extra: Vec<(Box<str>, Vec<u8>)>,
}

impl Stamp {
    impl_one! {
        /// Every `RSP_FIELD` pair across responders and verified auth plugins, in order.
        pub fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> { self.answers.iter().flat_map(|a| a.fields()).chain(self.extra.iter().map(|(n, v)| (n.as_ref(), v.as_slice()))) }
        /// Appends validated response fields (e.g. from `verify` / `verify_io` `RSP_FIELD*`).
        pub fn push_fields(&mut self, fields: &[(Box<str>, Vec<u8>)]) { self.extra.extend(fields.iter().cloned()); }
    }

    #[cfg(test)]
    pub(crate) fn from_answers(
        answers: Vec<busbar_plugin_sdk::host_side::codec::auth::Responded>,
    ) -> Self {
        Self {
            status: None,
            answers,
            extra: Vec::new(),
        }
    }
}

impl Chain {
    impl_one! {
        /// Refuses a chain member whose module verifies no inbound caller, at boot and under `--validate` alike.
        fn verifies(image: &Image, name: &str, module: &str) -> Result<(), Refusal> { if image.masks().0 & (busbar_plugin_sdk::auth::M_VERIFY | busbar_plugin_sdk::auth::M_VERIFY_IO) != 0 { return Ok(()); } Err(Refusal::new(BOOT_FATAL, format!("an auth chain cannot use this member: identity-providers.{name} (module '{module}') does not verify inbound callers"))) }
        /// Whether this auth chain contains any plugin verifier (needing header/peer marshalling).
        pub fn has_plugin(&self) -> bool { self.0.iter().any(|l| matches!(l, Link::Plugin { auth, .. } if auth.responder().is_none())) }
        /// Whether any verifier in this chain uses async `M_VERIFY_IO` without sync `M_VERIFY`.
        pub fn has_async_verify(&self) -> bool { self.0.iter().any(|l| matches!(l, Link::Plugin { auth, .. } if auth.responder().is_none() && !auth.is_sync_verify() && auth.has_verify_io())) }
        /// Returns the `FB_SETTLE`-capable auth instance matching `provider`, if present in this chain.
        pub fn settle_auth(&self, provider: &str) -> Option<Arc<Auth>> { self.0.iter().find_map(|l| match l { Link::Plugin { name, auth, .. } if name == provider && auth.has_settle() => Some(Arc::clone(auth)), _ => None }) }
        /// Walks the chain over `head` (a request head's records), judging core keys against `keys`.
        pub fn authenticate(&self, head: Records<'_>, keys: &Keys) -> Outcome { self.authenticate_for(head, &[], "", &[], keys, None) }
        /// Synchronous fast path for non-plugin chains (core keys / anonymous) when no async refresh or replay claim is needed.
        pub fn try_authenticate_sync(&self, head: Records<'_>, keys: &Keys) -> Option<Outcome> { if self.has_plugin() { return None; } let mut waits = None; let out = self.walk(head, &[], "", &[], keys, None, &mut waits); waits.is_none().then_some(out) }
        /// The first responder member's name in this chain, if any.
        pub fn first_responder(&self) -> Option<&str> { self.0.iter().find_map(|l| match l { Link::Plugin { name, auth, .. } if auth.responder().is_some() => Some(name.as_str()), _ => None }) }
    }

    /// Walks chain responder members (`D_RESPONDER`) in order; headers union and the first `RSP_STATUS` short-circuits.
    pub fn respond(&self, head: Records<'_>, peer: &str, tls_peer_cert: &[u8]) -> Stamp {
        let mut stamp = Stamp::default();
        if self.first_responder().is_none() {
            return stamp;
        }
        let h = responder_head(head);
        let asked = AuthIn {
            method: h.method,
            path: h.path,
            query: h.query,
            authority: h.authority,
            headers: &h.headers,
            peer,
            tls_peer_cert,
            body: &[],
            now_s: now_s(),
        };
        for link in &self.0 {
            let Link::Plugin { name, auth, .. } = link else {
                continue;
            };
            if auth.responder().is_none() {
                continue;
            }
            match auth.respond(&asked) {
                Ok(Some(responded)) => {
                    let status = responded.status();
                    stamp.answers.push(responded);
                    if let Some(code) = status {
                        stamp.status = Some(code);
                        break;
                    }
                }
                Ok(None) => {}
                Err(why) => {
                    crate::pipeline::warn(&format!("auth responder `{name}` failed: {why}"))
                }
            }
        }
        stamp
    }

    /// The admin door's walk: an issued credential's replay claim is won on this thread. It cannot await a key refresh:
    /// one KEYS_STALE starts runs detached, and the caller is unverified until it lands (unavailable when it failed).
    pub fn authenticate_for(
        &self,
        head: Records<'_>,
        body: &[u8],
        peer: &str,
        tls_peer_cert: &[u8],
        keys: &Keys,
        signer: Option<&Option<crate::tokens::Signer>>,
    ) -> Outcome {
        let mut waits = None;
        let outcome = self.walk(head, body, peer, tls_peer_cert, keys, signer, &mut waits);
        match waits {
            Some(Waits::Claim(scope, key, ttl, kind, subject)) => {
                claimed(keys, keys.claim_replay(&scope, &key, ttl), kind, &subject)
            }
            Some(Waits::Refresh(done)) if *done.borrow() == Some(false) => Outcome::Unavailable,
            _ => outcome,
        }
    }

    /// Revalidates an already-admitted admin request without consuming a second replay claim.
    pub fn authenticate_for_recheck(
        &self,
        head: Records<'_>,
        body: &[u8],
        peer: &str,
        tls_peer_cert: &[u8],
        keys: &Keys,
        signer: Option<&Option<crate::tokens::Signer>>,
    ) -> Outcome {
        let mut waits = None;
        let outcome = self.walk(head, body, peer, tls_peer_cert, keys, signer, &mut waits);
        match waits {
            Some(Waits::Claim(_, _, _, kind, subject)) => {
                key_outcome(keys, keys.issued_owner(kind, &subject))
            }
            Some(Waits::Refresh(done)) if *done.borrow() == Some(false) => Outcome::Unavailable,
            _ => outcome,
        }
    }

    /// The data path's walk: an issued credential's replay claim awaits the Store, async `M_VERIFY_IO`
    /// verifiers run without blocking a worker, and a KEYS_STALE refresh awaits its answer (then the chain
    /// is walked once more).
    pub async fn authenticate_async(
        &self,
        head: Records<'_>,
        body: &[u8],
        peer: &str,
        tls_peer_cert: &[u8],
        keys: &Keys,
    ) -> Outcome {
        let mut waits = settled(self, head, keys).await;
        let mut outcome = if self.has_async_verify() {
            self.walk_async(head, body, peer, tls_peer_cert, keys, &mut waits)
                .await
        } else {
            self.walk(head, body, peer, tls_peer_cert, keys, None, &mut waits)
        };
        if let Some(Waits::Refresh(done)) = &mut waits {
            let cur = *done.borrow();
            let refreshed = match cur {
                Some(ok) => ok,
                None => done.changed().await.is_ok() && *done.borrow() == Some(true),
            };
            if !refreshed {
                return Outcome::Unavailable;
            }
            waits = settled(self, head, keys).await;
            outcome = if self.has_async_verify() {
                self.walk_async(head, body, peer, tls_peer_cert, keys, &mut waits)
                    .await
            } else {
                self.walk(head, body, peer, tls_peer_cert, keys, None, &mut waits)
            };
        }
        match waits {
            Some(Waits::Claim(scope, key, ttl, kind, subject)) => claimed(
                keys,
                keys.claim_replay_async(&scope, &key, ttl).await,
                kind,
                &subject,
            ),
            _ => outcome,
        }
    }

    impl_one! {
        async fn walk_async<'c>(&'c self, head: Records<'_>, body: &[u8], peer: &str, tls_peer_cert: &[u8], keys: &Keys, waits: &mut Option<Waits<'c>>) -> Outcome { if matches!(self.0.as_slice(), [Link::Anonymous]) { return Outcome::Verified(Principal::Anonymous); } let stale = matches!(waits, Some(Waits::Stale)); let HeadInfo { method, path, query, authority, headers, presented, core_key } = parse_head(head, self.has_plugin()); let asked = AuthIn { method, path, query, authority, headers: &headers, peer, tls_peer_cert, body, now_s: now_s() }; let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30); for link in &self.0 { match link { Link::Anonymous => return Outcome::Verified(Principal::Anonymous), Link::Keys => { let Some(token) = core_key else { continue }; if stale { return Outcome::Unavailable; } else if token.starts_with(crate::tokens::DELEGATE_PREFIX) { if let Some((id, delegate)) = keys.verify_delegate_with(token, None) { if keys.entry(&id).is_some_and(|e| !e.key.enabled) { return Outcome::Disabled; } return Outcome::Verified(Principal::Delegate { id, scopes: delegate.scopes, held: Held { g: delegate.g.unwrap_or_default(), exp: delegate.exp }, ids: delegate.ids }); } } return key_outcome(keys, keys.verified_with(token, None)); } Link::Plugin { auth, .. } if auth.responder().is_some() => {} Link::Plugin { .. } if core_key.is_some() => {} Link::Plugin { name, auth, operator } => { let resync_failed = std::cell::Cell::new(false); let lookup = |kind: &str, id: &str| match keys.secret_unless(stale, kind, id) { Ok(secret) => secret, Err(()) => { resync_failed.set(true); SecureVec::new() } }; let verdict = auth.verify_async(&asked, &lookup, deadline).await; if resync_failed.get() { crate::pipeline::warn(&format!("auth `{name}` failed closed: key store resync unavailable")); return Outcome::Unavailable; } match verdict { Verdict::Identity { subject, replay, facts, .. } if auth.granted_kind().is_some() => { if facts.live_until.is_some_and(|t| t <= asked.now_s) { return Outcome::Unverified { presented: true }; } let kind = auth.granted_kind().unwrap_or_default(); let Some((key, ttl)) = replay else { return key_outcome(keys, keys.issued_owner(kind, &subject)); }; *waits = Some(Waits::Claim(format!("{name}\0{subject}"), key, ttl, kind, subject)); return Outcome::Unavailable; } Verdict::Identity { subject, .. } if crate::token_exchange::reserved_subject(&subject) => return Outcome::Unverified { presented: true }, Verdict::Identity { subject, groups, replay, facts } => { if facts.live_until.is_some_and(|t| t <= asked.now_s) { return Outcome::Unverified { presented: true }; } return Outcome::Verified(Principal::Identity { provider: name.clone(), subject, operator: *operator, roles: groups, replay, facts }); } Verdict::NotMine => {} Verdict::Rejected => return Outcome::Unverified { presented: true }, Verdict::Challenge(ch) => return Outcome::Challenged(ch), Verdict::KeysStale => { *waits = refresh_stale(name, auth).map(Waits::Refresh); return Outcome::Unverified { presented: true }; } Verdict::Unavailable(why) => { crate::pipeline::warn(&format!("auth `{name}` could not judge: {why}")); return Outcome::Unavailable; } } } } } Outcome::Unverified { presented } }
    }

    /// Walks the chain. What its verdict waits on, if anything, is left in `waits`. While the key table is dirty, a
    /// core credential makes it read the Store on this thread, unless `waits` comes in as [`Waits::Stale`].
    fn walk<'c>(
        &'c self,
        head: Records<'_>,
        body: &[u8],
        peer: &str,
        tls_peer_cert: &[u8],
        keys: &Keys,
        signer: Option<&Option<crate::tokens::Signer>>,
        waits: &mut Option<Waits<'c>>,
    ) -> Outcome {
        if matches!(self.0.as_slice(), [Link::Anonymous]) {
            return Outcome::Verified(Principal::Anonymous);
        }
        let stale = matches!(waits, Some(Waits::Stale));
        let HeadInfo {
            method,
            path,
            query,
            authority,
            headers,
            presented,
            core_key,
        } = parse_head(head, self.has_plugin());
        let asked = AuthIn {
            method,
            path,
            query,
            authority,
            headers: &headers,
            peer,
            tls_peer_cert,
            body,
            now_s: now_s(),
        };
        for link in &self.0 {
            match link {
                Link::Anonymous => return Outcome::Verified(Principal::Anonymous),
                Link::Keys => {
                    let Some(token) = core_key else {
                        continue;
                    };
                    if stale {
                        return Outcome::Unavailable;
                    }
                    if token.starts_with(crate::tokens::DELEGATE_PREFIX) {
                        if let Some((id, delegate)) = keys.verify_delegate_with(token, signer) {
                            if keys.entry(&id).is_some_and(|e| !e.key.enabled) {
                                return Outcome::Disabled;
                            }
                            let held = Held {
                                g: delegate.g.unwrap_or_default(),
                                exp: delegate.exp,
                            };
                            return Outcome::Verified(Principal::Delegate {
                                id,
                                scopes: delegate.scopes,
                                held,
                                ids: delegate.ids,
                            });
                        }
                    }
                    return key_outcome(keys, keys.verified_with(token, signer));
                }
                Link::Plugin { auth, .. } if auth.responder().is_some() => {}
                Link::Plugin { .. } if core_key.is_some() => {}
                Link::Plugin {
                    name,
                    auth,
                    operator,
                } => {
                    let resync_failed = std::cell::Cell::new(false);
                    let lookup = |kind: &str, id: &str| match keys.secret_unless(stale, kind, id) {
                        Ok(secret) => secret,
                        Err(()) => {
                            resync_failed.set(true);
                            SecureVec::new()
                        }
                    };
                    let verdict = auth.verify(&asked, &lookup);
                    if resync_failed.get() {
                        crate::pipeline::warn(&format!(
                            "auth `{name}` failed closed: key store resync unavailable"
                        ));
                        return Outcome::Unavailable;
                    }
                    match verdict {
                        // Issued-kind verdicts resolve to the live key owning the credential, after any replay claim wins.
                        Verdict::Identity {
                            subject,
                            replay,
                            facts,
                            ..
                        } if auth.granted_kind().is_some() => {
                            if facts.live_until.is_some_and(|t| t <= asked.now_s) {
                                return Outcome::Unverified { presented: true };
                            }
                            let kind = auth.granted_kind().unwrap_or_default();
                            let Some((key, ttl)) = replay else {
                                return key_outcome(keys, keys.issued_owner(kind, &subject));
                            };
                            // Each subject holds its own quota: one cannot spend the provider's.
                            let scope = format!("{name}\0{subject}");
                            *waits = Some(Waits::Claim(scope, key, ttl, kind, subject));
                            return Outcome::Unavailable;
                        }
                        // Auth plugins may never assert subjects in core's reserved namespaces (`vk_`, `user:`, `group:`).
                        Verdict::Identity { subject, .. }
                            if crate::token_exchange::reserved_subject(&subject) =>
                        {
                            return Outcome::Unverified { presented: true }
                        }
                        Verdict::Identity {
                            subject,
                            groups,
                            replay,
                            facts,
                        } => {
                            if facts.live_until.is_some_and(|t| t <= asked.now_s) {
                                return Outcome::Unverified { presented: true };
                            }
                            return Outcome::Verified(Principal::Identity {
                                provider: name.clone(),
                                subject,
                                operator: *operator,
                                roles: groups,
                                replay,
                                facts,
                            });
                        }
                        Verdict::NotMine => {}
                        Verdict::Rejected => return Outcome::Unverified { presented: true },
                        Verdict::Challenge(ch) => return Outcome::Challenged(ch),
                        Verdict::KeysStale => {
                            *waits = refresh_stale(name, auth).map(Waits::Refresh);
                            return Outcome::Unverified { presented: true };
                        }
                        Verdict::Unavailable(why) => {
                            crate::pipeline::warn(&format!("auth `{name}` could not judge: {why}"));
                            return Outcome::Unavailable;
                        }
                    }
                }
            }
        }
        Outcome::Unverified { presented }
    }
}

impl Chain {
    /// Opens auth chain `members` over admitted `images`; unconfigured/unmatched members are omitted fail-closed.
    pub fn open(
        images: &[Image],
        members: &[Member],
        opening: Option<&busbar_host::needs::Opening>,
        custody: Option<&crate::secrets::SecretCustody>,
        accept: &dyn Fn(&str) -> u8,
    ) -> Result<(Self, Vec<String>), Refusal> {
        Self::open_granting(images, members, &[], opening, custody, accept)
    }

    /// Runs `--validate` dry-run `CHECK` over configured auth chain `members`.
    pub fn check(
        images: &[Image],
        members: &[Member],
        unset: &[String],
        accept: &dyn Fn(&str) -> u8,
    ) -> Result<Vec<String>, Refusal> {
        let mut lines = Vec::new();
        for (index, member) in members.iter().enumerate() {
            let Member::Provider {
                name,
                module,
                settings,
            } = member
            else {
                continue;
            };
            // One with nothing to judge opens only when an issued kind is granted it; it is checked when it opens.
            let (Some(image), Some(settings)) = (auth_image(images, module), settings) else {
                continue;
            };
            Self::verifies(image, name, module)?;
            // Skip plugin settings check under --validate when a `${VAR}` placeholder is unset on this host.
            if unset.iter().any(|u| settings.contains(u.as_str())) {
                continue;
            }
            let acceptance = busbar_host::egress::Accept(accept(name));
            let err = |r: Refusal| Self::serving_refusal(index, name, r);
            let bound = crate::secrets::SecretCustody::bind_check(image, settings).map_err(err)?;
            let checked = Auth::validate(image, name, bound.as_bytes(), acceptance).map_err(err)?;
            lines.extend(checked);
        }
        Ok(lines)
    }

    /// The boot refusal of serving auth `index` (`identity-providers.<name>`), carrying `r`'s words.
    fn serving_refusal(index: usize, name: &str, r: Refusal) -> Refusal {
        Refusal::new(
            BOOT_FATAL,
            format!(
                "serving auth {index} (identity-providers.{name}): {}",
                r.text
            ),
        )
    }

    /// Like [`Self::open`], additionally granting configured `issued_kinds` to matching auth instances.
    pub fn open_granting(
        images: &[Image],
        members: &[Member],
        granted: &[(String, Vec<String>)],
        opening: Option<&busbar_host::needs::Opening>,
        custody: Option<&crate::secrets::SecretCustody>,
        accept: &dyn Fn(&str) -> u8,
    ) -> Result<(Self, Vec<String>), Refusal> {
        Self::open_granting_reaching(images, members, granted, opening, custody, accept, &|_| {
            Vec::new()
        })
    }

    /// Like [`Self::open_granting`], additionally passing per-provider `private_reach` origins.
    pub fn open_granting_reaching(
        images: &[Image],
        members: &[Member],
        granted: &[(String, Vec<String>)],
        opening: Option<&busbar_host::needs::Opening>,
        custody: Option<&crate::secrets::SecretCustody>,
        accept: &dyn Fn(&str) -> u8,
        reach: &dyn Fn(&str) -> Vec<busbar_plugin_sdk::net::ReachOrigin>,
    ) -> Result<(Self, Vec<String>), Refusal> {
        let (mut links, mut said) = (Vec::with_capacity(members.len()), Vec::new());
        for (index, member) in members.iter().enumerate() {
            match member {
                Member::Anonymous => links.push(Link::Anonymous),
                Member::Keys => links.push(Link::Keys),
                Member::Provider {
                    name,
                    settings: None,
                    ..
                } if !granted.iter().any(|(member, kinds)| member == name && !kinds.is_empty()) => said.push(format!(
                    "identity-providers.{name} has no `settings`: the chain naming it leaves it out and refuses (401) \
                     every caller only it verifies (under auth.admin_auth, every operator request) until it states \
                     them (the operator token: `settings: {{sha256: \"<SHA-256 of it, 64 lower-case hex>\"}}`)"
                )),
                Member::Provider {
                    name,
                    module,
                    settings,
                } => {
                    let settings = settings.as_deref().unwrap_or("{}");
                    let kinds = granted
                        .iter()
                        .find(|(member, _)| member == name)
                        .map_or(&[][..], |(_, kinds)| kinds.as_slice());
                    let Some(image) = auth_image(images, module) else {
                        said.push(format!(
                            "auth chain member `{name}`: no linked auth plugin answers module `{module}`; it verifies no one"
                        ));
                        continue;
                    };
                    Self::verifies(image, name, module)?;
                    let acceptance = busbar_host::egress::Accept(accept(name));
                    let err = |r: Refusal| Self::serving_refusal(index, name, r);
                    let (bound, secrets, trust) = match custody {
                        Some(c) => c.bind_config(image, settings).map_err(err)?,
                        None => (settings.to_owned(), Vec::new(), std::collections::HashMap::new()),
                    };
                    let held = opening.map(|o| o.clone().holding_all(secrets).trusting(trust).reaching(reach(name)));
                    let auth = Auth::open_granted(
                        image,
                        name,
                        bound.as_bytes(),
                        kinds,
                        held.as_ref(),
                        acceptance,
                    )
                    .map_err(err)?;
                    register_carriers(auth.carriers());
                    links.push(Link::Plugin {
                        name: name.clone(),
                        auth,
                        operator: image.masks().1 & busbar_plugin_sdk::auth::FB_OPERATOR != 0,
                    });
                }
            }
        }
        Ok((Self(links), said))
    }
}

/// `auth.unknown_key_refresh_s`: the least seconds between two KEYS_STALE refreshes of one auth instance.
pub static UNKNOWN_KEY_REFRESH_S: AtomicU64 = AtomicU64::new(30);
crate::impl_one! {
    /// Immutable slice of admitted auth D_CARRIER header names, read lock-free on the request path.
    #[derive(Debug, Default)] pub struct CarrierList(Box<[String]>);
    impl std::ops::Deref for CarrierList { type Target = [String]; fn deref(&self) -> &[String] { &self.0 } }
    static CARRIERS_LOCK: Mutex<()> = Mutex::new(());
    static CARRIERS_GEN: AtomicU64 = AtomicU64::new(1);
    static CARRIERS_SNAP: std::sync::LazyLock<arc_swap::ArcSwap<CarrierList>> = std::sync::LazyLock::new(|| arc_swap::ArcSwap::from_pointee(CarrierList::default()));
    thread_local! { static WORKER_CARRIERS: std::cell::RefCell<(u64, Arc<CarrierList>)> = std::cell::RefCell::new((0, Arc::new(CarrierList::default()))); }
    /// Worker-local cached snapshot of every admitted auth instance's D_CARRIER header names.
    pub fn carriers_snapshot() -> Arc<CarrierList> { WORKER_CARRIERS.with(|c| { fresh_carriers(c); Arc::clone(&c.borrow().1) }) }
    fn fresh_carriers(held: &std::cell::RefCell<(u64, Arc<CarrierList>)>) { let gen = CARRIERS_GEN.load(Ordering::Acquire); if held.borrow().0 != gen { *held.borrow_mut() = (gen, CARRIERS_SNAP.load_full()); } }
    /// Lends `read` the worker's list as it stands, without counting a reference to it on every request.
    pub(crate) fn with_carriers<R>(read: impl FnOnce(&[String]) -> R) -> R { WORKER_CARRIERS.with(|c| { fresh_carriers(c); read(&c.borrow().1) }) }
    /// Registers one or more admitted D_CARRIER header names (withheld from every plane, upstream and responder).
    pub fn register_carriers<S: AsRef<str>>(names: &[S]) { let _g = CARRIERS_LOCK.lock().unwrap_or_else(PoisonError::into_inner); let cur = CARRIERS_SNAP.load(); let fresh: Vec<String> = names.iter().map(AsRef::as_ref).filter(|n| !cur.iter().any(|c| c == n)).map(str::to_owned).collect(); if !fresh.is_empty() { let mut next = Vec::with_capacity(cur.len() + fresh.len()); next.extend(cur.iter().cloned()); next.extend(fresh); CARRIERS_SNAP.store(Arc::new(CarrierList(next.into_boxed_slice()))); CARRIERS_GEN.fetch_add(1, Ordering::Release); } }
}

impl_one! {
    /// What a walk's verdict waits on: an issued credential's replay claim or a single-flight KEYS_STALE refresh.
    /// `Stale`: the dirty key table could not be read again, so the walk judges no core credential and reads no Store itself.
    enum Waits<'c> { Claim(String, Vec<u8>, u64, &'c str, String), Refresh(tokio::sync::watch::Receiver<Option<bool>>), Stale }
    /// Reads a dirty key table again without holding the worker, when a link of `chain` would ask it about `head`: what
    /// the walk starts from.
    async fn settled<'c>(chain: &Chain, head: Records<'_>, keys: &Keys) -> Option<Waits<'c>> { let asks = |link: &Link| match link { Link::Anonymous => false, Link::Keys => parse_head(head, false).core_key.is_some(), Link::Plugin { auth, .. } => auth.granted_kind().is_some() }; if !keys.is_dirty() || !chain.0.iter().any(asks) { return None; } keys.resync_if_dirty_async().await.err().map(|_| Waits::Stale) }
    /// `Auth::refreshed_at` while a refresh is in flight.
    const REFRESHING: u64 = u64::MAX;
    /// Starts or joins one `refresh_bound` of `auth` after a KEYS_STALE verify on its own thread, single-flight coalesced.
    /// Within the refresh interval the last refresh answers again: fresh keys judge the caller, a failed one is unavailable.
    fn refresh_stale(name: &str, auth: &Arc<Auth>) -> Option<tokio::sync::watch::Receiver<Option<bool>>> {
        let mut slot = locked(&auth.refresh_flight); if let Some(rx) = slot.as_ref().filter(|rx| rx.borrow().is_none()) { return Some(rx.clone()); }
        let (now, last) = (now_s(), auth.refreshed_at.load(Ordering::Acquire)); if last != 0 && now < last.saturating_add(UNKNOWN_KEY_REFRESH_S.load(Ordering::Relaxed)) { return slot.clone(); }
        auth.refreshed_at.store(REFRESHING, Ordering::Release); let (tx, rx) = tokio::sync::watch::channel(None); *slot = Some(rx.clone()); drop(slot); let (auth_c, name) = (Arc::clone(auth), name.to_owned());
        let run = move || { struct Clear(Arc<Auth>, u64, tokio::sync::watch::Sender<Option<bool>>, bool); impl Drop for Clear { fn drop(&mut self) { self.0.refreshed_at.store(self.1, Ordering::Release); let _ = self.2.send(Some(self.3)); } } let mut clear = Clear(auth_c, now, tx, false); let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10); let read = busbar_host::rt::current_thread().map_err(|e| e.to_string()).and_then(|rt| rt.block_on(clear.0.refresh_bound(deadline)).map_err(|status| format!("status {status}"))); match read { Ok(next) => { clear.3 = true; clear.0.next_refresh_at.store(now.saturating_add(next.unwrap_or(3600).max(30)), Ordering::Release); } Err(why) => { crate::pipeline::warn(&format!("auth `{name}` could not refresh its keys: {why}")); clear.0.next_refresh_at.store(now.saturating_add(30), Ordering::Release); } } };
        match std::thread::Builder::new().name("busbar-keys".to_owned()).spawn(run) { Ok(_) => Some(rx), Err(_) => { auth.refreshed_at.store(last, Ordering::Release); *locked(&auth.refresh_flight) = None; None } }
    }
    impl Chain {
        pub(crate) fn refresh_due(&self) { let now = now_s(); for link in &self.0 { if let Link::Plugin { name, auth, .. } = link { let due = auth.next_refresh_at.load(Ordering::Acquire); if due != 0 && due <= now { let _ = refresh_stale(name, auth); } } } }
        pub(crate) fn has_refreshable(&self) -> bool { self.0.iter().any(|l| matches!(l, Link::Plugin { auth, .. } if auth.next_refresh_at.load(Ordering::Acquire) != 0)) }
    }
}

/// What [`Chain::authenticate_for`] and [`Chain::respond`] read off a request head.
struct HeadInfo<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    authority: &'a str,
    headers: Vec<Pair<'a>>,
    presented: bool,
    core_key: Option<&'a str>,
}

/// Responders see request metadata without credentials or verifier-specific carriers.
fn responder_head(head: Records<'_>) -> HeadInfo<'_> {
    let mut h = parse_head(head, true);
    h.headers
        .retain(|p| !crate::exchange::is_withheld(p.name.get(), &[]));
    h
}

/// Reads `head`: its method, path, query and authority, whether a credential was presented and the core key token
/// it carries; its header lines too when `collect_headers` (a plugin verifier or responder reads them), less every
/// line carrying a core token.
fn parse_head(head: Records<'_>, collect_headers: bool) -> HeadInfo<'_> {
    let (mut method, mut target, mut authority) = ("", "", "");
    let mut headers = Vec::new();
    let mut presented = false;
    let mut bearer = None;
    // Extraction order: `Authorization: Bearer`, then the two API-key headers (blank values ignored).
    let mut keyed: [Option<&str>; 2] = [None, None];
    for rec in head.flatten() {
        match rec.tag {
            g::H_METHOD => method = rec.text().unwrap_or_default(),
            g::H_PATH => target = rec.text().unwrap_or_default(),
            g::H_AUTHORITY => authority = rec.text().unwrap_or_default(),
            g::PAIR => {
                let Ok((name, value)) = rec.pair() else {
                    continue;
                };
                if name.eq_ignore_ascii_case("authorization") {
                    presented = true;
                    let token = bearer_token(value);
                    bearer = bearer.or(token);
                    if token.is_some_and(core_token) {
                        continue;
                    }
                } else if let Some(at) = KEY_FIELDS
                    .iter()
                    .position(|field| name.eq_ignore_ascii_case(field))
                {
                    let token = std::str::from_utf8(value).unwrap_or_default().trim();
                    if let (false, Some(slot)) = (token.is_empty(), keyed.get_mut(at)) {
                        presented = true;
                        *slot = slot.or(Some(token));
                    }
                    if core_token(token) {
                        continue;
                    }
                } else if name.eq_ignore_ascii_case("host") && authority.is_empty() {
                    authority = std::str::from_utf8(value).unwrap_or_default();
                }
                if collect_headers {
                    headers.push(Pair {
                        name: Str::new(name),
                        value: Bytes::new(value),
                    });
                }
            }
            _ => {}
        }
    }
    let [api_key, goog_key] = keyed;
    let core_key = bearer.or(api_key).or(goog_key).filter(|t| core_token(t));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    HeadInfo {
        method,
        path,
        query,
        authority,
        headers,
        presented,
        core_key,
    }
}

/// An issued credential once its replay claim is judged: a won claim resolves the owning key only now, a replay
/// verifies no one, an unjudgeable claim fails closed.
fn claimed(keys: &Keys, won: Option<bool>, kind: &str, subject: &str) -> Outcome {
    match won {
        Some(true) => key_outcome(keys, keys.issued_owner(kind, subject)),
        Some(false) => Outcome::Unverified { presented: true },
        None => Outcome::Unavailable,
    }
}

fn key_outcome(keys: &Keys, found: Option<(String, Option<String>, Held)>) -> Outcome {
    match found {
        Some((id, _, _)) if keys.entry(&id).is_some_and(|e| !e.key.enabled) => Outcome::Disabled,
        Some((id, admin, held)) => Outcome::Verified(Principal::Key { id, admin, held }),
        // The table could not be read again: this key may stand in the store.
        None if keys.is_dirty() => Outcome::Unavailable,
        None => Outcome::Unverified { presented: true },
    }
}

/// The linked auth image a member's module word names: the image's name, `busbar-auth-<module>`, or its
/// `auth-<module>` row.
fn auth_image<'i>(images: &'i [Image], module: &str) -> Option<&'i Image> {
    images
        .iter()
        .find(|image| image.kind == KindCode::Auth && image.answers_to(module))
}

fn head_key_token(head: Records<'_>) -> Option<&str> {
    head.flatten()
        .find_map(|rec| {
            let (name, value) = (rec.tag == g::PAIR).then(|| rec.pair().ok())??;
            name.eq_ignore_ascii_case("authorization")
                .then(|| bearer_token(value))?
        })
        .filter(|t| t.starts_with(TOKEN_PREFIX))
}

/// The token of one `authorization` value: the `Bearer` scheme (any case), one or more spaces, then the token.
fn bearer_token(value: &[u8]) -> Option<&str> {
    let line = std::str::from_utf8(value).ok()?;
    let (scheme, token) = line.split_once(' ')?;
    let token = token.trim_start_matches(' ').trim_end();
    (scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty()).then_some(token)
}

impl_one! {
    /// Whether `token` is core's own to judge: a key's token or a delegated one.
    fn core_token(token: &str) -> bool { token.starts_with(TOKEN_PREFIX) || token.starts_with(crate::tokens::DELEGATE_PREFIX) }
    /// The wall clock, in seconds since the epoch.
    pub fn now_s() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) }
}

/// One key of the key table. Its token is never kept: a token is believed by its signature, and stands while the key's
/// row does and states the generation the token was minted against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// `vk_<32 hex>`.
    pub id: String,
    pub name: String,
    /// The admin grant's scope (`full`, `read-only`), when the key holds one.
    pub admin: Option<String>,
    /// The admin grant's verb allow-list (`admin.verbs`), when restricted; `None` permits all verbs of `admin`.
    pub admin_verbs: Option<Vec<String>>,
    /// The group the key belongs to, when the mint named one.
    pub group: Option<String>,
    /// The RFC 8707 resource audience this key is bound to, when the mint named one.
    pub audience: Option<String>,
    /// The mint's plane grants (`allowed_<term>` and its list, as JSON), in mint order.
    pub grants: Vec<(String, String)>,
    /// Key-value labels attached at mint or patch (filtered via `GET /keys?label=k:v`).
    pub labels: std::collections::BTreeMap<String, String>,
    pub created_at: u64,
    pub revoked: bool,
    /// `false` once the operator disables it (`PATCH {"enabled": false}`): its token is refused 403.
    pub enabled: bool,
    /// Its token is refused from this Unix second on, when set.
    pub expires_at: Option<u64>,
    /// When it was deleted: its token is refused and no verb changes it.
    pub deleted_at: Option<u64>,
    /// Self-serve key provenance `(idp_provider, idp_subject)`.
    pub idp: Option<(String, String)>,
    generation: String,
    /// Unix seconds of the last rotation (`None` until first rotated).
    pub rotated_at: Option<u64>,
    /// Number of completed rotations (`0` on mint; `generation` view is `rotation_count + 1`).
    pub rotation_count: u64,
    /// When it was revoked; `None` while it is not, and for a row revoked before this was kept.
    pub revoked_at: Option<u64>,
}

impl Key {
    impl_one! {
        /// Whether a token of this key stands at `now`: not revoked, deleted or past the row's expiry.
        fn stands(&self, now: u64) -> bool { !self.revoked && self.deleted_at.is_none() && self.expires_at.is_none_or(|at| now < at) }
        /// Whether the key can authenticate at `now`: it stands and is enabled.
        fn live(&self, now: u64) -> bool { self.enabled && self.stands(now) }
    }

    impl_one! {
        /// Returns the key's data-plane grants (empty for admin keys).
        pub fn data_grants(&self) -> crate::grants::Grants { if self.admin.is_some() { crate::grants::Grants::default() } else { crate::grants::Grants::of_key(&self.grants) } }
    }
}

/// What a key credential was verified at: the generation its token names and the token's own expiry. A live answer
/// admitted on it stands on exactly these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub g: String,
    pub exp: u64,
}

/// Key mint parameters (`exp` defaults to 90 days when unset).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mint {
    pub name: String,
    pub admin: Option<String>,
    pub admin_verbs: Option<Vec<String>>,
    pub group: Option<String>,
    pub audience: Option<String>,
    pub grants: Vec<(String, String)>,
    pub labels: std::collections::BTreeMap<String, String>,
    pub exp: Option<u64>,
    pub enabled: Option<bool>,
}

const KEY_TTL_S: u64 = 90 * 86_400;
/// Bytes of a Store commit a mint leaves free, and a delegate's revocation, which may use more of it: what is left is
/// the operator's, whose own revocations and rotations are never held to either.
const MINT_ROOM: usize = 64 * 1024;
const REVOKE_ROOM: usize = 32 * 1024;

/// A core-issued resource ticket (`I_ISSUE_FOR_RESOURCE` / `P_ISSUED`), held until expiry or one-time use.
#[derive(Clone)]
pub struct Ticket {
    pub token: crate::snapshot::Secret,
    pub subject: String,
    pub provider: Option<String>,
    pub grants: crate::grants::Grants,
    pub group: Option<String>,
    pub key: Option<String>,
    pub plane: String,
    pub resource: String,
    pub record: Vec<u8>,
    pub once: bool,
    pub expires_at_s: u64,
    issued_seq: u64,
    consumed: bool,
    /// The generation its key stood at when it was issued: a rotation on any node cuts it.
    generation: Option<String>,
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("token", &"<redacted>")
            .field("subject", &self.subject)
            .field("resource", &self.resource)
            .field("once", &self.once)
            .field("expires_at_s", &self.expires_at_s)
            .finish()
    }
}

/// One key row paired with its precomputed data-plane grants, published lock-free via `ArcSwap`.
#[derive(Debug)]
pub(crate) struct KeyEntry {
    pub(crate) key: Key,
    pub(crate) grants: crate::grants::Grants,
}

const REPLAY_SHARDS: usize = 16;

#[derive(Debug, Default)]
struct ReplayShard {
    entries: HashMap<[u8; 32], (Arc<str>, u64)>,
    per_scope: HashMap<Arc<str>, usize>,
    /// The second this shard was last swept in.
    swept: u64,
}

impl ReplayShard {
    fn dec_in(per: &mut HashMap<Arc<str>, usize>, scope: &Arc<str>) {
        if let Some(n) = per.get_mut(scope) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per.remove(scope);
            }
        }
    }

    impl_one! {
        fn dec(&mut self, scope: &Arc<str>) { Self::dec_in(&mut self.per_scope, scope); }
        /// Drops the expired claims, at most sixteen of them handed to `expired`. Nothing more expires within one second, so
        /// a second sweep in it walks nothing.
        fn sweep(&mut self, now: u64, expired: &mut Vec<([u8; 32], u64)>) -> usize { if std::mem::replace(&mut self.swept, now) == now { return 0; } let (before, per) = (self.entries.len(), &mut self.per_scope); self.entries.retain(|digest, (scope, exp)| { if *exp > now { return true; } Self::dec_in(per, scope); if expired.len() < 16 { expired.push((*digest, *exp)); } false }); before - self.entries.len() }
    }
}

#[derive(Debug)]
struct ReplayTable {
    shards: [Mutex<ReplayShard>; REPLAY_SHARDS],
    total: AtomicUsize,
}

impl Default for ReplayTable {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(ReplayShard::default())),
            total: AtomicUsize::new(0),
        }
    }
}

impl ReplayTable {
    impl_one! {
        fn shard_of(scope: &str) -> usize { let h = scope.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| { (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3) }); usize::from((h & 15) as u8) }
        fn remove_entry(&self, shard: &mut ReplayShard, digest: &[u8; 32]) { if let Some((old_scope, _)) = shard.entries.remove(digest) { shard.dec(&old_scope); self.total.fetch_sub(1, Ordering::Relaxed); } }
    }

    fn claim(
        &self,
        scope: &str,
        key: &[u8],
        until: u64,
        now: u64,
    ) -> (Option<bool>, Vec<([u8; 32], u64)>) {
        const MAX_CLAIMS: usize = 65_536;
        const ADMIN_RESERVE: usize = 4_096;
        const MAX_PER_SCOPE: usize = 32_768;
        let digest = busbar_crypto::sha256_parts(&[scope.as_bytes(), b"\0", key]);
        let is_admin = scope.starts_with("admin:");
        let cap = if is_admin {
            MAX_CLAIMS
        } else {
            MAX_CLAIMS - ADMIN_RESERVE
        };
        let mut expired = Vec::new();
        let idx = Self::shard_of(scope);
        let mut shard = locked(&self.shards[idx]);
        if let Some((_, exp)) = shard.entries.get(&digest) {
            if *exp > now {
                return (Some(false), expired);
            }
            self.remove_entry(&mut shard, &digest);
        }
        let scope_over = |s: &ReplayShard| {
            !is_admin && s.per_scope.get(scope).copied().unwrap_or(0) >= MAX_PER_SCOPE
        };
        if scope_over(&shard) || self.total.load(Ordering::Relaxed) >= cap {
            let r = shard.sweep(now, &mut expired);
            self.total.fetch_sub(r, Ordering::Relaxed);
            if scope_over(&shard) {
                return (None, expired);
            }
            if self.total.load(Ordering::Relaxed) >= cap {
                drop(shard);
                for (_, other) in self.shards.iter().enumerate().filter(|(j, _)| *j != idx) {
                    self.total
                        .fetch_sub(locked(other).sweep(now, &mut expired), Ordering::Relaxed);
                }
                shard = locked(&self.shards[idx]);
                if shard
                    .entries
                    .get(&digest)
                    .is_some_and(|(_, exp)| *exp > now)
                {
                    return (Some(false), expired);
                }
                if self.total.load(Ordering::Relaxed) >= cap || scope_over(&shard) {
                    return (None, expired);
                }
            }
        }
        let scope_arc = shard
            .per_scope
            .get_key_value(scope)
            .map(|(k, _)| Arc::clone(k))
            .unwrap_or_else(|| Arc::<str>::from(scope));
        shard
            .entries
            .insert(digest, (Arc::clone(&scope_arc), until));
        *shard.per_scope.entry(scope_arc).or_insert(0) += 1;
        self.total.fetch_add(1, Ordering::Relaxed);
        (Some(true), expired)
    }

    fn release(&self, scope: &str, key: &[u8], expected_until: u64) {
        let digest = busbar_crypto::sha256_parts(&[scope.as_bytes(), b"\0", key]);
        let mut shard = locked(&self.shards[Self::shard_of(scope)]);
        if shard
            .entries
            .get(&digest)
            .is_some_and(|(_, exp)| *exp == expected_until)
        {
            self.remove_entry(&mut shard, &digest);
        }
    }
}

/// Virtual key table, token signer, delegate revocations, replay guard, and resource tickets.
pub struct Keys {
    cache_id: u64,
    signer_epoch: AtomicU64,
    rows: Mutex<Vec<Key>>,
    index: arc_swap::ArcSwap<HashMap<String, Arc<KeyEntry>>>,
    signer: arc_swap::ArcSwapOption<crate::tokens::Signer>,
    revoked: Mutex<Vec<(String, u64)>>,
    revoked_set: arc_swap::ArcSwap<HashSet<String>>,
    replays: ReplayTable,
    issued: Mutex<Vec<Issued>>,
    issued_by_id: arc_swap::ArcSwap<HashMap<String, Vec<Issued>>>,
    /// Keyed by the ticket's digest: a map key is moved and dropped unwiped.
    tickets: Mutex<HashMap<[u8; 32], Ticket>>,
    ticket_seq: AtomicU64,
    changed: tokio::sync::watch::Sender<u64>,
    store: Mutex<Option<Arc<crate::store::CoreStore>>>,
    last_raw: Mutex<Option<Vec<u8>>>,
    // Serializes store snapshot writes so earlier mutations cannot overwrite newer revokes/rotations.
    persist_lock: Mutex<()>,
    // When the last async reread of a dirty table failed: it answers whoever asked before then.
    async_resync: tokio::sync::Mutex<Option<std::time::Instant>>,
    // `dirty_gen != synced_gen` triggers a fail-closed store resync after an indeterminate write.
    dirty_gen: AtomicU64,
    synced_gen: AtomicU64,
    // `limits.max_keys_per_principal`: the most live keys one group (or no group) holds; 0 is unlimited.
    group_cap: AtomicU64,
    // Token verifications cached since the last flush, over every worker.
    verified_n: AtomicU64,
}

impl Default for Keys {
    impl_one! { fn default() -> Self { Self::signed_by(None) } }
}

/// Extracts the bare `bbt1.` ticket, allowing a short vendor prefix like `ek_` (ephemeral client secret).
pub fn bare_ticket(token: &str) -> Option<&str> {
    let i = token.find("bbt1.")?;
    let p = &token[..i];
    (i == 0
        || (p.len() <= 6
            && p.ends_with('_')
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')))
    .then(|| &token[i..])
}

/// Inputs for minting a core-issued resource ticket (`I_ISSUE_FOR_RESOURCE`).
pub struct TicketSpec {
    pub subject: String,
    pub provider: Option<String>,
    pub grants: crate::grants::Grants,
    pub group: Option<String>,
    pub key: Option<String>,
    pub plane: String,
    pub resource: String,
    pub record: Vec<u8>,
    pub once: bool,
    pub ttl_s: u64,
}

/// Audit target paired with a key mutation (`(ledger, actor)`) so key and audit row commit atomically.
pub type KeyAudit<'a> = (&'a crate::audit::Ledger, &'a str);
pub type MintOutcome = (Key, SecureString, Option<(String, SecureString)>);
/// A rotated key, its new token, and the Unix second that token is signed to expire at.
pub type Rotated = (Key, SecureString, u64);
/// Prefix of the refusal of a mint or rebind past [`Keys::cap_group_keys`].
pub const OVER_KEY_CAP: &str = "over_key_cap: ";
/// A local replay claim, released when dropped armed (its Store claim failed, or the claiming future was dropped).
struct LocalClaim<'a>(&'a ReplayTable, &'a str, &'a [u8], u64, bool);

impl Drop for LocalClaim<'_> {
    fn drop(&mut self) {
        if self.4 {
            self.0.release(self.1, self.2, self.3);
        }
    }
}

type TableSnapshot = (Vec<Key>, Option<Option<Vec<u8>>>);
type ReplayPrep = (Arc<st::CoreStore>, [u8; 32], u64, u64, Vec<([u8; 32], u64)>);

impl_one! {
    const BBK_CACHE_MAX: usize = 512;
    type BbkCacheKey = (u64, u64, [u8; 32]);
    struct BbkCache { entries: HashMap<BbkCacheKey, crate::tokens::KeyClaims>, order: std::collections::VecDeque<BbkCacheKey> }
    impl BbkCache { fn new() -> Self { Self { entries: HashMap::new(), order: std::collections::VecDeque::new() } } fn get(&self, key: &BbkCacheKey) -> Option<crate::tokens::KeyClaims> { self.entries.get(key).cloned() } fn insert(&mut self, key: BbkCacheKey, claims: crate::tokens::KeyClaims) { if let Some(slot) = self.entries.get_mut(&key) { *slot = claims; return; } while self.entries.len() >= BBK_CACHE_MAX { if let Some(old) = self.order.pop_front() { self.entries.remove(&old); } } self.order.push_back(key); self.entries.insert(key, claims); } }
    static NEXT_KEYS_ID: AtomicU64 = AtomicU64::new(1);
    thread_local! { static BBK_CACHE: std::cell::RefCell<BbkCache> = std::cell::RefCell::new(BbkCache::new()); }
}

impl Keys {
    /// An empty table whose tokens `signer` signs.
    pub fn signed_by(signer: Option<crate::tokens::Signer>) -> Self {
        Self {
            cache_id: NEXT_KEYS_ID.fetch_add(1, Ordering::Relaxed),
            signer_epoch: AtomicU64::new(1),
            rows: Mutex::default(),
            index: arc_swap::ArcSwap::from_pointee(HashMap::new()),
            signer: arc_swap::ArcSwapOption::new(signer.map(Arc::new)),
            revoked: Mutex::default(),
            revoked_set: arc_swap::ArcSwap::from_pointee(HashSet::new()),
            replays: ReplayTable::default(),
            issued: Mutex::default(),
            issued_by_id: arc_swap::ArcSwap::from_pointee(HashMap::new()),
            tickets: Mutex::default(),
            ticket_seq: AtomicU64::new(0),
            changed: tokio::sync::watch::channel(0).0,
            store: Mutex::default(),
            last_raw: Mutex::default(),
            persist_lock: Mutex::default(),
            async_resync: tokio::sync::Mutex::default(),
            dirty_gen: AtomicU64::new(0),
            synced_gen: AtomicU64::new(0),
            group_cap: AtomicU64::new(0),
            verified_n: AtomicU64::new(0),
        }
    }

    /// Caps the live keys one group (or no group at all) may hold (`0`: unlimited), held on every admin mint and rebind.
    pub fn cap_group_keys(&self, cap: u64) {
        self.group_cap.store(cap, Ordering::Release);
    }

    impl_one! {
        /// Refuses a live key joining `group` when `rows` already hold the cap of other live keys there.
        fn check_group_cap(&self, rows: &[Key], id: &str, group: Option<&str>) -> Result<(), String> { let cap = self.group_cap.load(Ordering::Acquire); if cap == 0 { return Ok(()); } let now = now_s(); let held = rows.iter().filter(|k| k.id != id && k.live(now) && k.group.as_deref() == group).count(); if u64::try_from(held).unwrap_or(u64::MAX) < cap { return Ok(()); } let at = group.map_or_else(|| "the unbound keys".to_owned(), |g| format!("group `{g}`")); Err(format!("{OVER_KEY_CAP}{at} already hold {held} live key(s), the most limits.max_keys_per_principal ({cap}) allows")) }
    }

    impl_one! {
        fn mark_dirty(&self) { self.dirty_gen.fetch_add(1, Ordering::AcqRel); }
        /// Claims the replay protection `principal`'s verdict states (won when it states none). Each subject holds its own
        /// quota: one cannot spend its provider's.
        pub(crate) async fn claim_identity(&self, principal: &Principal) -> Option<bool> { let Principal::Identity { provider, subject, replay: Some((key, ttl)), .. } = principal else { return Some(true); }; self.claim_replay_async(&format!("{provider}\0{subject}"), key, *ttl).await }
        /// Whether an indeterminate store write left the in-memory table needing a store resync.
        pub fn is_dirty(&self) -> bool { self.dirty_gen.load(Ordering::Acquire) != self.synced_gen.load(Ordering::Acquire) }
        fn generation_of(&self, key: Option<&str>) -> Option<String> { self.entry(key?).map(|e| e.key.generation.clone()) }
        /// Whether `ticket` can be used no more: past its expiry, used up, or its key rotated or deleted since.
        fn spent(&self, ticket: &Ticket, now: u64) -> bool { ticket.expires_at_s <= now || ticket.consumed || ticket.generation != self.generation_of(ticket.key.as_deref()) }
        /// Whether `token` is a ticket of a key, while the table that judges its key may miss a revocation.
        pub(crate) fn ticket_waits(&self, token: &str) -> bool { self.is_dirty() && bare_ticket(token).is_some_and(|t| locked(&self.tickets).get(&busbar_crypto::sha256(t.as_bytes())).is_some_and(|held| held.generation.is_some())) }
        fn resynced(&self) -> Result<(), String> { if self.is_dirty() { Err("the key table is still dirty after 4 resyncs".to_owned()) } else { Ok(()) } }
        fn marker_fenced(raw: Option<&[u8]>) -> Result<bool, String> { raw.map(crate::atrest::decode_marker).transpose().map(|m| m.is_some_and(|kids| !kids.is_empty())) }
        pub(crate) fn entry(&self, id: &str) -> Option<Arc<KeyEntry>> { self.index.load().get(id).cloned() }
        /// The name of the key `id` while the table holds it; the Store is not asked about any other id.
        pub fn name_of(&self, id: &str) -> Option<String> { self.entry(id).filter(|e| e.key.deleted_at.is_none()).map(|e| e.key.name.clone()) }
        /// Whether the caller known as `subject` still stands: a key while it is enabled, unrevoked and unexpired.
        pub(crate) fn subject_stands(&self, subject: &str) -> bool { !subject.starts_with(KEY_ID_PREFIX) || self.entry(subject).is_some_and(|e| e.key.enabled && e.key.stands(now_s())) }
        fn signer(&self, why: &str) -> Result<Arc<crate::tokens::Signer>, String> { self.signer.load_full().ok_or_else(|| format!("{why}: no signing key is configured")) }
        /// Mints a key and its one-time token.
        pub fn mint(&self, mint: Mint) -> Result<(Key, String), String> { self.mint_audited(mint, None, None).map(|(k, t, _)| (k, t.into_string())) }
        /// Verifies a `bbk_` token and returns `(key_id, admin_scope)` if standing at its current generation.
        pub fn verify(&self, token: &str) -> Option<(String, Option<String>)> { self.verified(token).map(|(id, admin, _)| (id, admin)) }
        pub fn verified(&self, token: &str) -> Option<(String, Option<String>, Held)> { self.verified_with(token, None) }
        #[cfg(test)]
        pub fn verify_delegate(&self, token: &str) -> Option<(String, crate::tokens::Delegate)> { self.verify_delegate_with(token, None) }
        fn secret_unless(&self, stale: bool, kind: &str, id: &str) -> Result<SecureVec, ()> { if stale { Err(()) } else { self.try_issued_secret(kind, id) } }
        fn any_revoked(&self, ids: &[String]) -> bool { let set = self.revoked_set.load(); !set.is_empty() && ids.iter().any(|id| set.contains(id)) }
        #[cfg(test)]
        pub fn issued_secret(&self, kind: &str, id: &str) -> Vec<u8> { self.try_issued_secret(kind, id).map(|s| s.as_slice().to_vec()).unwrap_or_default() }
        /// Drops every cached token verification and re-reads the key table from the Store when one is attached (replay
        /// protection is kept). Answers how many were cached since the last flush, over every worker.
        pub fn flush_caches(&self) -> u64 { self.signer_epoch.fetch_add(1, Ordering::Release); let dropped = self.verified_n.swap(0, Ordering::AcqRel); if locked(&self.store).is_some() { self.mark_dirty(); let _ = self.resync_if_dirty(); } dropped }
        pub fn get(&self, id: &str) -> Option<Key> { let _ = self.resync_if_dirty(); if let Some(e) = self.index.load().get(id) { return Some(e.key.clone()); } let store = locked(&self.store).clone()?; let gone = st::host_get_sync(&store, "busbar.keys", "tombstone.v1", id.as_bytes()).and_then(|raw| raw.map(|raw| decode_state(&raw, &[], false)).transpose()); gone.map_err(|why| crate::pipeline::warn(&format!("the deleted key's record could not be read: {why}"))).ok()??.0.into_iter().next() }
        /// The deleted keys past `after`, which leave the table for a Store record each; none when not `asked` for.
        fn tombstones(&self, asked: bool, after: Option<&str>) -> Result<Vec<Key>, String> { let Some(store) = locked(&self.store).clone().filter(|_| asked) else { return Ok(Vec::new()); }; let after = after.map(|a| a.as_bytes().to_vec()); st::run_sync(&store, move |store| async move { st::host_scan_fold_after(&store, "busbar.keys", "tombstone.v1", after.as_deref(), Vec::new(), |gone: &mut Vec<Key>, _, raw| { gone.extend(decode_state(raw, &[], false)?.0); Ok(()) }).await }) }
        pub fn list(&self) -> Vec<Key> { let _ = self.resync_if_dirty(); locked(&self.rows).clone() }
        /// Fail-closed authoritative snapshot `(keys, store_table_bytes)` directly from Store when attached.
        pub fn authoritative_table_snapshot(&self) -> Result<TableSnapshot, String> { let Some(store) = locked(&self.store).clone() else { return Ok((locked(&self.rows).clone(), None)); }; let fenced = Self::is_fenced(&store)?; let signer = self.signer.load(); let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers()); let raw = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")?; let (rows, _, _) = raw.as_deref().map(|b| decode_state(b, sealers, fenced)).transpose()?.unwrap_or_default(); Ok((rows, Some(raw))) }
        /// Revokes key `id`, invalidating all its tokens immediately.
        pub fn revoke(&self, id: &str) -> Result<Option<Key>, String> { self.revoke_with(id, None) }
        /// Rotates key `id` to a new generation, invalidating all prior tokens and delegates.
        pub fn rotate(&self, id: &str) -> Result<Option<(Key, String)>, String> { self.rotate_with(id, None) }
        /// Refuses a `signer` that cannot open the credentials the key table holds sealed: they would be lost.
        pub fn opened_by(&self, signer: Option<&crate::tokens::Signer>) -> Result<(), String> { let (raw, sealers) = (locked(&self.last_raw).clone(), signer.map_or(&[][..], |s| s.sealers())); raw.map_or(Ok(()), |raw| decode_state(&raw, sealers, false).map(|_| ()).map_err(|why| format!("BUSBAR-8040 signing-key-in-use: the key table is sealed under a key this configuration drops; list that key first in auth.signing_keys_verify_only until a key write (a mint, PATCH or rotate) has sealed the table again: {why}"))) }
        /// Replaces the active token signer on reload (`None` disables signing and verification).
        pub fn resign(&self, signer: Option<crate::tokens::Signer>) { self.signer.store(signer.map(Arc::new)); self.signer_epoch.fetch_add(1, Ordering::Release); self.notify(); }
        /// Opens an at-rest envelope under the current signing key or a verify-only one (a rotation under way).
        pub(crate) fn open_sealed(&self, meta: [&str; 4], env: &str) -> Option<busbar_plugin_sdk::secure::SecureVec> { self.signer.load().as_deref()?.sealers().iter().find_map(|s| s.open_credential(meta, env)) }
        fn notify(&self) { self.changed.send_modify(|n| *n = n.wrapping_add(1)); }
        pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<u64> { self.changed.subscribe() }
        pub(crate) fn deadline(&self, id: &str) -> Option<u64> { self.index.load().get(id).and_then(|e| e.key.expires_at) }
    }

    /// Bounded keyset page in ascending `id` order, cloning at most `limit + 1` matching keys; `deleted` adds the deleted
    /// keys the Store keeps.
    pub fn page(
        &self,
        limit: usize,
        cursor: Option<&str>,
        deleted: bool,
        pred: impl Fn(&Key) -> bool,
    ) -> Result<Vec<Key>, String> {
        let _ = self.resync_if_dirty();
        let cap = limit.saturating_add(1);
        let first = |rows: &[Key], gone: &[Key]| -> Vec<Key> {
            let mut top = std::collections::BTreeMap::<&str, &Key>::new();
            for key in rows.iter().chain(gone) {
                if cursor.is_some_and(|a| key.id.as_str() <= a) || !pred(key) {
                    continue;
                }
                if top.len() < cap
                    || top
                        .last_key_value()
                        .is_some_and(|(max_id, _)| key.id.as_str() <= *max_id)
                {
                    top.insert(key.id.as_str(), key);
                    if top.len() > cap {
                        top.pop_last();
                    }
                }
            }
            top.into_values().cloned().collect()
        };
        let live = first(&locked(&self.rows), &[]);
        // Read after the table: a key deleted in between is in both, and its deleted row wins.
        let gone = self.tombstones(deleted, cursor)?;
        Ok(if gone.is_empty() {
            live
        } else {
            first(&live, &gone)
        })
    }

    fn finish_resync(&self, raw: Option<Vec<u8>>, fenced: bool, gen: u64) -> Result<bool, String> {
        let signer = self.signer.load();
        let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers());
        let (rows, rev, iss) = raw
            .as_deref()
            .map(|b| decode_state(b, sealers, fenced))
            .transpose()?
            .unwrap_or_default();
        let _serial = locked(&self.persist_lock);
        if self.synced_gen.load(Ordering::Acquire) >= gen {
            return Ok(true);
        }
        if self.dirty_gen.load(Ordering::Acquire) != gen {
            return Ok(false);
        }
        self.commit_mem(rows, rev, iss, raw);
        self.synced_gen.store(gen, Ordering::Release);
        Ok(true)
    }

    fn resync_prep(&self) -> Option<(u64, Arc<crate::store::CoreStore>)> {
        let gen = self.dirty_gen.load(Ordering::Acquire);
        if gen == self.synced_gen.load(Ordering::Acquire) {
            return None;
        }
        match locked(&self.store).clone() {
            Some(store) => Some((gen, store)),
            None => {
                self.synced_gen.store(gen, Ordering::Release);
                None
            }
        }
    }

    impl_one! {
        /// Asynchronously resyncs the key table from the store when dirty, avoiding blocking Tokio workers. One caller
        /// reads at a time, and those who waited while its read failed share the failure.
        pub async fn resync_if_dirty_async(&self) -> Result<(), String> { if !self.is_dirty() { return Ok(()); } let asked = std::time::Instant::now(); let mut failed = self.async_resync.lock().await; if self.is_dirty() && failed.is_some_and(|at| at > asked) { return Err("the key table could not be read again".to_owned()); } let read: Result<(), String> = async { for _ in 0..4 { let Some((gen, store)) = self.resync_prep() else { return Ok(()); }; let marker = st::host_get(&store, AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY).await?; let fenced = Self::marker_fenced(marker.as_deref())?; let raw = st::host_get(&store, "busbar.keys", "keys.v1", b"table").await?; if self.finish_resync(raw, fenced, gen)? { return Ok(()); } } self.resynced() }.await; *failed = read.is_err().then(std::time::Instant::now); read }
        /// Polls the attached Store for key table updates made by peer nodes and reloads when changed.
        pub fn refresh(&self) -> Result<(), String> { let Some(store) = locked(&self.store).clone() else { return Ok(()); }; let (before, gen) = (locked(&self.last_raw).clone(), self.dirty_gen.load(Ordering::Acquire)); let raw = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")?; if raw == before { return Ok(()); } self.follow(raw, Self::is_fenced(&store)?, before.as_deref(), gen).inspect_err(|_| self.mark_dirty()) }
        /// Installs the table `raw` a poll read, unless this node wrote or was marked dirty since it held `before` at `gen`.
        fn follow(&self, raw: Option<Vec<u8>>, fenced: bool, before: Option<&[u8]>, gen: u64) -> Result<(), String> { let signer = self.signer.load(); let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers()); let (rows, rev, iss) = raw.as_deref().map(|b| decode_state(b, sealers, fenced)).transpose()?.unwrap_or_default(); let _serial = locked(&self.persist_lock); if locked(&self.last_raw).as_deref() == before && self.dirty_gen.load(Ordering::Acquire) == gen { self.commit_mem(rows, rev, iss, raw); self.synced_gen.store(gen, Ordering::Release); } Ok(()) }
        /// Polls the attached Store asynchronously for peer key-table updates; keeps the last table on read error.
        pub async fn follow_store(&self) -> Result<(), String> { let Some(store) = locked(&self.store).clone() else { return Ok(()); }; let (before, gen) = (locked(&self.last_raw).clone(), self.dirty_gen.load(Ordering::Acquire)); let raw = st::host_get(&store, "busbar.keys", "keys.v1", b"table").await?; if raw == before { return Ok(()); } let marker = st::host_get(&store, AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY).await?; self.follow(raw, Self::marker_fenced(marker.as_deref())?, before.as_deref(), gen) }
    }

    fn resync_if_dirty(&self) -> Result<(), String> {
        for _ in 0..4 {
            let Some((gen, store)) = self.resync_prep() else {
                return Ok(());
            };
            let fenced = Self::is_fenced(&store)?;
            let raw = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")?;
            if self.finish_resync(raw, fenced, gen)? {
                return Ok(());
            }
        }
        self.resynced()
    }

    fn sync_side_indexes(&self, rev: &[(String, u64)], iss: &[Issued]) {
        let rev_set: HashSet<String> = rev.iter().map(|(id, _)| id.clone()).collect();
        self.revoked_set.store(Arc::new(rev_set));
        let mut by_id: HashMap<String, Vec<Issued>> = HashMap::with_capacity(iss.len());
        for c in iss {
            by_id
                .entry(c.public_id.clone())
                .or_default()
                .push(c.clone());
        }
        self.issued_by_id.store(Arc::new(by_id));
    }

    fn sync_index(&self, rows: &[Key]) {
        let mut map = HashMap::with_capacity(rows.len());
        for key in rows {
            map.insert(
                key.id.clone(),
                Arc::new(KeyEntry {
                    grants: key.data_grants(),
                    key: key.clone(),
                }),
            );
        }
        self.index.store(Arc::new(map));
    }

    impl_one! { fn is_fenced(store: &Arc<st::CoreStore>) -> Result<bool, String> { let raw = st::host_get_sync(store, AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY)?; Self::marker_fenced(raw.as_deref()) } }

    /// Hydrates persisted keys, delegate revocations and issued credentials from `store` and persists
    /// future mutations into `store` with CAS version checks. Fails closed if reading or decoding fails.
    pub fn attach_store(&self, store: Arc<crate::store::CoreStore>) -> Result<(), String> {
        let _serial = locked(&self.persist_lock);
        let (fenced, signer) = (Self::is_fenced(&store)?, self.signer.load());
        let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers());
        let raw = crate::store::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")?;
        if let Some(ref bytes) = raw {
            let (loaded_keys, loaded_revoked, loaded_issued) =
                decode_state(bytes, sealers, fenced)?;
            let mut rows = locked(&self.rows);
            let mut seen: HashSet<String> = rows.iter().map(|k| k.id.clone()).collect();
            let fresh = |k: &Key| seen.insert(k.id.clone());
            rows.extend(loaded_keys.into_iter().filter(fresh));
            self.sync_index(&rows);
            let now = now_s();
            let mut revoked = locked(&self.revoked);
            let mut seen: HashSet<String> = revoked.iter().map(|(id, _)| id.clone()).collect();
            let fresh = |(id, exp): &(String, u64)| *exp > now && seen.insert(id.clone());
            revoked.extend(loaded_revoked.into_iter().filter(fresh));
            let mut issued = locked(&self.issued);
            let at = |c: &Issued| (c.kind.clone(), c.public_id.clone());
            let mut seen: HashSet<_> = issued.iter().map(at).collect();
            issued.extend(loaded_issued.into_iter().filter(|c| seen.insert(at(c))));
            self.sync_side_indexes(&revoked, &issued);
        }
        *locked(&self.last_raw) = raw;
        *locked(&self.store) = Some(store);
        Ok(())
    }

    fn commit_mem(
        &self,
        rows: Vec<Key>,
        rev: Vec<(String, u64)>,
        iss: Vec<Issued>,
        raw: Option<Vec<u8>>,
    ) {
        self.sync_side_indexes(&rev, &iss);
        *locked(&self.issued) = iss;
        *locked(&self.revoked) = rev;
        self.sync_index(&rows);
        *locked(&self.rows) = rows;
        *locked(&self.last_raw) = raw;
        self.notify();
    }

    fn publish_mem(
        &self,
        rows: Vec<Key>,
        rev: Vec<(String, u64)>,
        iss: Vec<Issued>,
        expected: &Option<Vec<u8>>,
        next: Vec<u8>,
    ) {
        let _serial = locked(&self.persist_lock);
        if *locked(&self.last_raw) == *expected {
            self.commit_mem(rows, rev, iss, Some(next));
            let prev = self.dirty_gen.fetch_add(1, Ordering::AcqRel);
            let _ = self.synced_gen.compare_exchange(
                prev,
                prev + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        } else if *locked(&self.last_raw) != Some(next) {
            self.mark_dirty();
        }
    }

    fn mutate_with<R>(
        &self,
        audit: Option<(&crate::audit::Ledger, &str, &str, &str)>,
        apply: impl FnMut(
            &mut Vec<Key>,
            &mut Vec<(String, u64)>,
            &mut Vec<Issued>,
        ) -> Result<(R, bool), String>,
    ) -> Result<R, String> {
        self.mutate_guarded(audit.map(|(l, a, r, p)| (l, a, r, p, None)), None, apply)
    }

    fn mutate_guarded<R>(
        &self,
        audit: Option<(&crate::audit::Ledger, &str, &str, &str, Option<u64>)>,
        extra_guard: Option<st::HostCasGuard<'_>>,
        mut apply: impl FnMut(
            &mut Vec<Key>,
            &mut Vec<(String, u64)>,
            &mut Vec<Issued>,
        ) -> Result<(R, bool), String>,
    ) -> Result<R, String> {
        self.mutate_guarded_ext(audit, extra_guard, 0, |rows, rev, iss, _| {
            apply(rows, rev, iss)
        })
    }

    impl_one! {
        /// One key-table mutation, its audit row beside it. `room`: the commit bytes to leave free (0: not asked).
        fn mutate_guarded_ext<R>(&self, audit: Option<(&crate::audit::Ledger, &str, &str, &str, Option<u64>)>, extra_guard: Option<st::HostCasGuard<'_>>, room: usize, mut apply: impl FnMut(&mut Vec<Key>, &mut Vec<(String, u64)>, &mut Vec<Issued>, &mut Option<Key>) -> Result<(R, bool), String>) -> Result<R, String> { let snap = || (locked(&self.rows).clone(), locked(&self.revoked).clone(), locked(&self.issued).clone()); let store = locked(&self.store).clone(); let Some(store) = store else { let _serial = locked(&self.persist_lock); let (mut rows, mut rev, mut iss) = snap(); let mut tombstone = None; let (out, changed) = apply(&mut rows, &mut rev, &mut iss, &mut tombstone)?; if changed { if let Some((l, act, res, actor, cg)) = audit { l.try_admin_typed(&crate::audit::AdminRow { action: act, resource: res, outcome: "applied", actor, config_generation: cg, ..Default::default() })?; } self.commit_mem(rows, rev, iss, None); } return Ok(out); }; let dirty = self.is_dirty(); let signer = self.signer.load(); let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers()); let durable = store.store().info().durability != busbar_host::store::Durability::Ephemeral; for attempt in 0..8 { let fenced = Self::is_fenced(&store)?; let (mut rows, mut rev, mut iss, expected) = if attempt == 0 && !dirty { let _serial = locked(&self.persist_lock); let (r, v, i) = snap(); (r, v, i, locked(&self.last_raw).clone()) } else { let g = self.dirty_gen.load(Ordering::Acquire); let raw = crate::store::host_get_sync(&store, "busbar.keys", "keys.v1", b"table")?; let (r, v, i) = raw.as_deref().map(|b| decode_state(b, sealers, fenced)).transpose()?.unwrap_or_default(); { let _serial = locked(&self.persist_lock); if self.dirty_gen.load(Ordering::Acquire) == g && self.synced_gen.load(Ordering::Acquire) < g { self.commit_mem(r.clone(), v.clone(), i.clone(), raw.clone()); self.synced_gen.store(g, Ordering::Release); } } (r, v, i, raw) }; let mut tombstone = None; let (out, changed) = apply(&mut rows, &mut rev, &mut iss, &mut tombstone)?; if !changed { return Ok(out); } let next = encode_state(&rows, &rev, &iss, sealers.first())?; if room != 0 && next.len().saturating_mul(2).saturating_add(room) > store.store().commit_out() { return Err("key_table_full: key table is near the store commit limit; delete unused keys before minting new ones".to_owned()); } let tomb_row = tombstone.as_ref().map(|t| encode_state(std::slice::from_ref(t), &[], &[], None).map(|bytes| (t.id.clone(), bytes))).transpose()?; let mut staged = audit.filter(|(l, ..)| l.journal_has_store()).map(|(l, a, r, p, cg)| l.prepare_audit_with(a, r, p, cg)).transpose()?; let mut batch = vec![("busbar.keys", "keys.v1", b"table".as_slice(), expected.as_deref(), next.as_slice())]; if let Some((ref tid, ref tbytes)) = tomb_row { batch.push(("busbar.keys", "tombstone.v1", tid.as_bytes(), None, tbytes.as_slice())); }; if !fenced && durable && !iss.is_empty() { if let Some(sealer) = sealers.first() { batch.push((AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY, None, sealer.kid().as_bytes())); } }; if let Some(s) = staged.as_ref().filter(|s| s.has_store) { batch.push((crate::audit::AUDIT_STORE_INSTANCE, s.schema.as_str(), s.key.as_slice(), None, s.bytes.as_slice())); } let write_res = match extra_guard { Some(g) => st::host_cas_guarded_sync(&store, &[g], &batch), None => st::host_cas_batch_sync(&store, &batch) }; let applied = match write_res { Ok(false) => { if let Some(g) = extra_guard { if st::host_get_sync(&store, g.0, g.1, g.2)?.as_deref() != g.3 { return Err("group_changed: group configuration changed during key mutation".to_owned()); } } false } Ok(true) => true, Err(why) => { let mut outcome = None; for probe in 0..3 { if probe > 0 { std::thread::sleep(std::time::Duration::from_millis(20)); } let cur = st::host_get_sync(&store, "busbar.keys", "keys.v1", b"table"); if cur.as_ref().ok().and_then(Option::as_deref) == Some(next.as_slice()) { outcome = Some(Ok(true)); break; }; if staged.as_ref().filter(|s| s.has_store).is_some_and(|s| st::host_get_sync(&store, crate::audit::AUDIT_STORE_INSTANCE, &s.schema, &s.key).ok().flatten().is_some_and(|raw| raw == s.bytes)) { match cur.ok().flatten().and_then(|raw| decode_state(&raw, sealers, fenced).ok().map(|s| (s, raw))) { Some(((r, v, i), raw)) => { self.publish_mem(r, v, i, &expected, raw); } None => self.mark_dirty() } if let Some(s) = staged.take() { s.commit(); } return Ok(out); }; if matches!(cur, Ok(ref raw) if raw == &expected) { outcome = Some(Err(why.clone())); break; } } match outcome { Some(Ok(applied)) => applied, Some(Err(err)) => return Err(err), None => { self.mark_dirty(); if let Some(s) = staged.take() { s.mark_dirty(); } return Err(format!("indeterminate: {why}")); } } } }; if applied { if let Some(s) = staged.take() { s.commit(); } else if let Some((l, act, res, actor, cg)) = audit { let _ = l.try_admin_typed(&crate::audit::AdminRow { action: act, resource: res, outcome: "applied", actor, config_generation: cg, ..Default::default() }); } self.publish_mem(rows, rev, iss, &expected, next); return Ok(out); }; if let Some(s) = staged.filter(|s| s.has_store) { let _ = s.resync_if_present(&store)?; } } Err("key table write conflict after retries".to_owned()) }
    }

    /// Mints a short-lived ticket for `spec.resource` carrying `spec.record`, clamped to 1..=600 seconds
    /// and bounded to 256 active tickets per key / 4096 per node.
    pub fn issue_ticket(&self, spec: TicketSpec) -> Option<(String, u64)> {
        const MAX_TTL_S: u64 = 600;
        const MAX_PER_KEY: usize = 256;
        const MAX_NODE: usize = 4096;
        if spec.resource.is_empty() {
            return None;
        }
        let mut token = String::with_capacity(37);
        token.push_str("bbt1.");
        push_hex_lower(&mut token, &busbar_crypto::random::<16>().ok()?);
        let now = now_s();
        let ttl = if spec.ttl_s == 0 {
            60
        } else {
            spec.ttl_s.clamp(1, MAX_TTL_S)
        };
        let expires_at_s = now.saturating_add(ttl);
        let mut guard = locked(&self.tickets);
        fn owner_of<'a>(
            k: Option<&'a str>,
            p: Option<&'a str>,
            s: &'a str,
        ) -> Option<(bool, &'a str, &'a str)> {
            k.map(|v| (true, "", v))
                .or_else(|| (!s.is_empty()).then_some((false, p.unwrap_or(""), s)))
        }
        if let Some(owner_id) =
            owner_of(spec.key.as_deref(), spec.provider.as_deref(), &spec.subject)
        {
            let mut count = 0usize;
            let mut oldest: Option<(u64, [u8; 32])> = None;
            for (k, t) in guard.iter() {
                if t.expires_at_s > now
                    && !t.consumed
                    && owner_of(t.key.as_deref(), t.provider.as_deref(), &t.subject)
                        == Some(owner_id)
                {
                    count += 1;
                    if oldest.as_ref().is_none_or(|(seq, _)| t.issued_seq < *seq) {
                        oldest = Some((t.issued_seq, *k));
                    }
                }
            }
            if count >= MAX_PER_KEY {
                if let Some((_, victim)) = oldest {
                    guard.remove(&victim);
                }
            }
        }
        if guard.len() >= MAX_NODE {
            guard.retain(|_, t| t.expires_at_s > now && !t.consumed);
            if guard.len() >= MAX_NODE {
                return None;
            }
        }
        let issued_seq = self.ticket_seq.fetch_add(1, Ordering::Relaxed);
        guard.insert(
            busbar_crypto::sha256(token.as_bytes()),
            Ticket {
                token: crate::snapshot::Secret(token.clone()),
                subject: spec.subject,
                provider: spec.provider,
                grants: spec.grants,
                group: spec.group,
                generation: self.generation_of(spec.key.as_deref()),
                key: spec.key,
                plane: spec.plane,
                resource: spec.resource,
                record: spec.record,
                once: spec.once,
                expires_at_s,
                issued_seq,
                consumed: false,
            },
        );
        Some((token, expires_at_s))
    }

    /// Verifies (and atomically consumes if `once`) a core-issued resource ticket only when `accept`
    /// confirms the ticket is authorized for the target plane and resource.
    pub fn take_ticket_for(
        &self,
        token: &str,
        accept: impl FnOnce(&Ticket) -> bool,
    ) -> Option<Ticket> {
        let token = &busbar_crypto::sha256(bare_ticket(token)?.as_bytes());
        let now = now_s();
        let mut guard = locked(&self.tickets);
        let found = guard.get(token)?;
        if self.spent(found, now) {
            guard.remove(token);
            return None;
        }
        if !accept(found) {
            return None;
        }
        if found.once {
            guard.remove(token)
        } else {
            Some(found.clone())
        }
    }

    fn build_key(&self, mint: Mint) -> Result<(Key, SecureString), String> {
        let signer = self.signer("signed-token minting is unavailable")?;
        let id = busbar_crypto::random::<16>().map_err(|e| format!("CSPRNG unavailable: {e:?}"))?;
        let exp = mint
            .exp
            .unwrap_or_else(|| now_s().saturating_add(KEY_TTL_S));
        let key = Key {
            id: format!("{KEY_ID_PREFIX}{}", hex_lower(&id)),
            name: mint.name,
            admin: mint.admin,
            admin_verbs: mint.admin_verbs,
            group: mint.group,
            audience: mint.audience,
            grants: mint.grants,
            labels: mint.labels,
            created_at: now_s(),
            revoked: false,
            enabled: mint.enabled.unwrap_or(true),
            expires_at: Some(exp),
            deleted_at: None,
            idp: None,
            generation: generation()?,
            rotated_at: None,
            rotation_count: 0,
            revoked_at: None,
        };
        let token = signer.mint_for(&key.id, exp, &key.generation, key.audience.as_deref());
        Ok((key, token.into()))
    }

    impl_one! {
        /// Mints a key (with optional core-issued credential `issue`) and optional atomic admin audit row.
        pub fn mint_audited(&self, mint: Mint, issue: Option<(&str, &busbar_plugin_sdk::host_side::codec::auth::IssuedShape)>, audit: Option<KeyAudit<'_>>) -> Result<MintOutcome, String> { self.mint_audited_guarded(mint, issue, audit, None, None) }
        /// [`Self::mint_audited`] with an additional read-only Store precondition and optional config generation.
        pub fn mint_audited_guarded(&self, mint: Mint, issue: Option<(&str, &busbar_plugin_sdk::host_side::codec::auth::IssuedShape)>, audit: Option<KeyAudit<'_>>, guard: Option<st::HostCasGuard<'_>>, config_generation: Option<u64>) -> Result<MintOutcome, String> { let drawn = match issue { Some((kind, shape)) => { let mut public_id = shape.id_prefix.to_string(); public_id.push_str(&draw(&shape.id_alphabet, shape.id_len.saturating_sub(public_id.len()))?); Some((kind, public_id, draw(&shape.secret_alphabet, shape.secret_len)?)) } None => None }; let (key, token) = self.build_key(mint)?; let cred = drawn.as_ref().map(|(kind, public_id, secret)| Issued { key: key.id.clone(), kind: (*kind).to_owned(), public_id: public_id.clone(), secret: SecureVec::from(secret.as_bytes()) }); let res = format!("key:{}", key.id); self.mutate_guarded_ext(audit.map(|(l, a)| (l, "key.create", res.as_str(), a, config_generation)), guard, MINT_ROOM, |rows, _, issued, _| { if key.live(now_s()) { self.check_group_cap(rows, &key.id, key.group.as_deref())?; } rows.push(key.clone()); if let Some(c) = &cred { issued.push(c.clone()); } Ok(((), true)) })?; Ok((key, token, drawn.map(|(_, id, sec)| (id, sec)))) }
    }

    /// Resyncs the table and lends `f` the signer that verifies a delegated token, with the second it is judged at.
    fn resolve_signer<T>(
        &self,
        override_signer: Option<&Option<crate::tokens::Signer>>,
        f: impl FnOnce(&crate::tokens::Signer, u64) -> Option<T>,
    ) -> Option<(u64, T)> {
        self.resync_if_dirty().ok()?;
        let now = now_s();
        let held = self.signer.load();
        let signer = override_signer.map_or_else(|| held.as_deref(), Option::as_ref)?;
        Some((now, f(signer, now)?))
    }

    impl_one! {
        /// [`Self::verify`], with what the token was verified at; `override_signer` judges it in place of the table's own.
        pub fn verified_with(&self, token: &str, override_signer: Option<&Option<crate::tokens::Signer>>) -> Option<(String, Option<String>, Held)> { self.resync_if_dirty().ok()?; let now = now_s(); let claims = if let Some(ov) = override_signer { ov.as_ref()?.key_claims_any(token, now)? } else { let epoch = self.signer_epoch.load(Ordering::Acquire); let cache_key = (self.cache_id, epoch, busbar_crypto::sha256(token.as_bytes())); if let Some(hit) = BBK_CACHE.with(|c| c.borrow().get(&cache_key)) { if hit.exp <= now { return None; } hit } else { let held = self.signer.load(); let claims = held.as_deref()?.key_claims_any(token, now)?; if self.signer_epoch.load(Ordering::Acquire) == epoch { BBK_CACHE.with(|c| c.borrow_mut().insert(cache_key, claims.clone())); self.verified_n.fetch_add(1, Ordering::Relaxed); } claims } }; let index = self.index.load(); let key = &index.get(&claims.sub)?.key; (key.stands(now) && !key.revoked && key.deleted_at.is_none() && claims.exp > now && claims.g.as_deref() == Some(key.generation.as_str()) && claims.audience == key.audience).then(|| (key.id.clone(), key.admin.clone(), Held { g: key.generation.clone(), exp: claims.exp })) }
    }

    /// The admin-door refusal reason for a stored-key token (`bbk_`) signed by this node and holding an admin grant
    /// that is revoked or expired. Data-only keys and forged tokens return `None` (generic `credential_invalid`).
    pub fn admin_cred_reason(&self, head: Records<'_>) -> Option<&'static str> {
        let token = head_key_token(head)?;
        let now = now_s();
        let signer = self.signer.load();
        let (claims, token_expired) = signer.as_deref()?.signed_key_claims(token, now)?;
        let index = self.index.load();
        let key = &index.get(&claims.sub)?.key;
        key.admin.as_ref()?;
        if key.revoked || claims.g.as_deref() != Some(key.generation.as_str()) {
            return Some("credential_revoked");
        }
        if token_expired || key.expires_at.is_some_and(|at| at <= now) {
            return Some("credential_expired");
        }
        None
    }

    pub fn verify_delegate_with(
        &self,
        token: &str,
        override_signer: Option<&Option<crate::tokens::Signer>>,
    ) -> Option<(String, crate::tokens::Delegate)> {
        let (now, delegate) = self.resolve_signer(override_signer, |s, n| s.delegate(token, n))?;
        if self.any_revoked(&delegate.ids) {
            return None;
        }
        let index = self.index.load();
        let key = &index.get(&delegate.sub)?.key;
        (key.stands(now) && delegate.g.as_deref() == Some(key.generation.as_str()))
            .then(|| (key.id.clone(), delegate))
    }

    fn revoke_check(&self, caller: &Principal, id: &str, now: u64) -> Option<u64> {
        let signer_guard = self.signer.load();
        let signer = signer_guard.as_deref()?;
        let exp = crate::tokens::id_exp(id).filter(|exp| *exp > now)?;
        let allowed = match caller {
            Principal::Key { id: root, .. } => signer.id_belongs_to(id, root),
            Principal::Delegate { id: root, ids, .. } => {
                let own = ids.first().map(String::as_str);
                own == Some(id) || signer.id_minted_by(id, root, own)
            }
            Principal::Anonymous | Principal::Identity { .. } => false,
        };
        allowed.then_some(exp)
    }

    fn revoke_commit(&self, id: &str, exp: u64, now: u64) -> Result<bool, String> {
        self.mutate_guarded_ext(None, None, REVOKE_ROOM, |_, revoked, _, _| {
            revoked.retain(|(_, until)| *until > now);
            let added = !revoked.iter().any(|(known, _)| known == id);
            if added {
                revoked.push((id.to_owned(), exp));
            }
            Ok((true, added))
        })
    }

    /// Revokes delegated token `id` if owned/minted by `caller`, cutting live answers and all descendants.
    #[cfg(test)]
    pub fn revoke_delegate(&self, caller: &Principal, id: &str) -> Result<bool, String> {
        let now = now_s();
        match self.revoke_check(caller, id, now) {
            Some(exp) => self.revoke_commit(id, exp, now),
            None => Ok(false),
        }
    }

    /// Async delegate revocation offloading the store CAS write to Tokio's blocking threads.
    pub async fn revoke_delegate_async(
        self: &Arc<Self>,
        caller: &Principal,
        id: &str,
    ) -> Result<bool, String> {
        let now = now_s();
        let Some(exp) = self.revoke_check(caller, id, now) else {
            return Ok(false);
        };
        let (keys, id) = (Arc::clone(self), id.to_owned());
        tokio::task::spawn_blocking(move || keys.revoke_commit(&id, exp, now))
            .await
            .map_err(|e| format!("delegate revoke task failed: {e}"))?
    }

    /// Fail-closed async authoritative key ID list directly from Store when attached.
    pub async fn authoritative_key_ids_async(&self) -> Result<Vec<String>, String> {
        let Some(store) = locked(&self.store).clone() else {
            return Ok(locked(&self.rows).iter().map(|k| k.id.clone()).collect());
        };
        let marker = st::host_get(
            &store,
            AT_REST_INSTANCE,
            AT_REST_KID_SCHEMA,
            AT_REST_KIDS_KEY,
        )
        .await?;
        let (fenced, raw, signer) = (
            Self::marker_fenced(marker.as_deref())?,
            st::host_get(&store, "busbar.keys", "keys.v1", b"table").await?,
            self.signer.load(),
        );
        let sealers = signer.as_deref().map_or(&[][..], |s| s.sealers());
        let (rows, _, _) = raw
            .as_deref()
            .map(|b| decode_state(b, sealers, fenced))
            .transpose()?
            .unwrap_or_default();
        Ok(rows.into_iter().map(|k| k.id).collect())
    }

    impl_one! {
        /// Mints or returns the single self-serve key for `(provider, subject)`.
        pub fn issue_self(&self, who: (&str, &str), grants: Vec<(String, String)>, group: String, exp: u64) -> Result<(Key, String), SelfMint> { self.issue_self_guarded(who, grants, group, exp, None).map(|(key, token, _)| (key, token.into_string())) }
    }

    /// [`Self::issue_self`] under `group_guard`, with whether it bound a key that named no provider to this one.
    pub fn issue_self_guarded(
        &self,
        (provider, subject): (&str, &str),
        grants: Vec<(String, String)>,
        group: String,
        exp: u64,
        group_guard: Option<st::HostCasGuard<'_>>,
    ) -> Result<(Key, SecureString, bool), SelfMint> {
        let signer = self
            .signer("signed-token minting is unavailable")
            .map_err(SelfMint::Failed)?;
        let fresh = generation().map_err(SelfMint::Failed)?;
        let id = busbar_crypto::random::<16>()
            .map_err(|e| SelfMint::Failed(format!("CSPRNG unavailable: {e:?}")))?;
        let new_id = format!("{KEY_ID_PREFIX}{}", hex_lower(&id));
        // A sign-in that changes nothing writes nothing: what a peer wrote is read here and not met at a lost swap.
        self.refresh().map_err(SelfMint::Failed)?;
        let (mut held, mut adopted) = (None, false);
        let issued = self
            .mutate_guarded_ext(None, group_guard, MINT_ROOM, |rows, _, _, _| {
                (held, adopted) = (None, false);
                let mine = |key: &&mut Key| {
                    key.deleted_at.is_none()
                        && key.idp.as_ref().is_some_and(|(_, sub)| sub == subject)
                };
                match rows.iter_mut().find(mine) {
                    Some(key) => {
                        if let Some((words, why)) = hold_of(key, provider) {
                            held = Some((words, format!("key:{}#{why}", key.id)));
                            return Ok((None, false));
                        }
                        let before = key.clone();
                        if key.idp.as_ref().is_some_and(|(p, _)| p.is_empty()) {
                            key.idp = Some((provider.to_owned(), subject.to_owned()));
                            adopted = true;
                        }
                        key.grants.clone_from(&grants);
                        let exp = key.expires_at.map_or(exp, |at| exp.min(at));
                        let token = signer.mint(&key.id, exp, &key.generation);
                        Ok((Some((key.clone(), token.into())), *key != before))
                    }
                    None => {
                        let key = Key {
                            id: new_id.clone(),
                            name: subject.to_owned(),
                            admin: None,
                            admin_verbs: None,
                            group: Some(group.clone()),
                            audience: None,
                            grants: grants.clone(),
                            labels: std::collections::BTreeMap::new(),
                            created_at: now_s(),
                            revoked: false,
                            enabled: true,
                            expires_at: None,
                            deleted_at: None,
                            idp: Some((provider.to_owned(), subject.to_owned())),
                            generation: fresh.clone(),
                            rotated_at: None,
                            rotation_count: 0,
                            revoked_at: None,
                        };
                        let token = signer.mint(&key.id, exp, &key.generation);
                        rows.push(key.clone());
                        Ok((Some((key, token.into())), true))
                    }
                }
            })
            .map_err(SelfMint::Failed)?;
        if let Some((words, on)) = held {
            return Err(SelfMint::Held(words, on));
        }
        issued
            .map(|(key, token)| (key, token, adopted))
            .ok_or_else(|| SelfMint::Failed("self-serve key mint did not complete".to_owned()))
    }

    /// A delegated token minted by this table's current signer ([`crate::tokens::Signer::mint_delegate`]): its id and
    /// token; refused [`crate::tokens::UNSIGNED`] when no signing key is configured.
    pub(crate) fn sign_delegate_via(
        &self,
        root: (&str, &str),
        ch: &[String],
        sc: &[(String, Vec<String>)],
        times: (u64, u64),
        via: Option<&str>,
    ) -> Result<(String, String), &'static str> {
        let signer_guard = self.signer.load();
        let signer = signer_guard.as_deref().ok_or(crate::tokens::UNSIGNED)?;
        signer.mint_delegate_via(root.0, root.1, ch, sc, times, via)
    }

    /// Mints a key alongside a core-issued credential of `kind`, returning `(key, token, public_id, secret)` once.
    pub fn mint_issuing(
        &self,
        mint: Mint,
        kind: &str,
        shape: &busbar_plugin_sdk::host_side::codec::auth::IssuedShape,
    ) -> Result<(Key, String, (String, String)), String> {
        let (k, t, cred) = self.mint_audited(mint, Some((kind, shape)), None)?;
        let (id, secret) = cred.ok_or_else(|| "missing issued credential".to_owned())?;
        Ok((k, t.into_string(), (id, secret.into_string())))
    }

    /// The `(kind, public id)` of each credential issued beside key `id`, never a secret.
    pub fn issued_ids(&self, id: &str) -> Vec<(String, String)> {
        locked(&self.issued)
            .iter()
            .filter(|i| i.key == id)
            .map(|i| (i.kind.clone(), i.public_id.clone()))
            .collect()
    }

    /// Returns the secret of the live credential of `kind` with public id `id`, or `Err(())` when
    /// a required store resync failed (callers must fail closed rather than verifying against empty bytes).
    pub(crate) fn try_issued_secret(&self, kind: &str, id: &str) -> Result<SecureVec, ()> {
        if self.resync_if_dirty().is_err() {
            return Err(());
        }
        let by_id = self.issued_by_id.load();
        let Some(found) = by_id
            .get(id)
            .and_then(|list| list.iter().find(|i| i.kind == kind))
        else {
            return Ok(SecureVec::new());
        };
        if self
            .index
            .load()
            .get(&found.key)
            .is_some_and(|e| e.key.stands(now_s()))
        {
            Ok(found.secret.clone())
        } else {
            Ok(SecureVec::new())
        }
    }

    /// The standing key that owns the credential of `kind` with public id `id`: its id, admin scope and what it
    /// stands at.
    pub fn issued_owner(&self, kind: &str, id: &str) -> Option<(String, Option<String>, Held)> {
        self.resync_if_dirty().ok()?;
        let by_id = self.issued_by_id.load();
        let found = by_id
            .get(id)
            .and_then(|list| list.iter().find(|i| i.kind == kind))?;
        let now = now_s();
        let index = self.index.load();
        let key = &index.get(&found.key).filter(|e| e.key.stands(now))?.key;
        Some((
            key.id.clone(),
            key.admin.clone(),
            Held {
                g: key.generation.clone(),
                exp: key
                    .expires_at
                    .unwrap_or_else(|| now.saturating_add(KEY_TTL_S)),
            },
        ))
    }

    fn prep_replay(&self, scope: &str, key: &[u8], ttl: u64) -> Result<ReplayPrep, Option<bool>> {
        let now = now_s();
        let until = now.saturating_add(ttl.clamp(1, 86_400));
        let (local, expired) = self.replays.claim(scope, key, until, now);
        if local != Some(true) {
            return Err(local);
        }
        let Some(store) = locked(&self.store).clone() else {
            return Err(Some(true));
        };
        let digest = busbar_crypto::sha256_parts(&[scope.as_bytes(), b"\0", key]);
        Ok((store, digest, now, until, expired))
    }

    /// Claims `key` under `scope` for `ttl` (clamped 1..=86,400s); fails closed (`None`) on cap or store error.
    pub fn claim_replay(&self, scope: &str, key: &[u8], ttl: u64) -> Option<bool> {
        let (store, digest, now, until, expired) = match self.prep_replay(scope, key, ttl) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let mut claim = LocalClaim(&self.replays, scope, key, until, true);
        let won = st::host_claim_replay_sync(&store, digest, now, until, expired);
        let won = judged(won);
        claim.4 = won.is_none();
        won
    }

    /// Asynchronous [`Keys::claim_replay`]: awaits the backing Store round-trip without blocking Tokio workers
    /// or holding the `store` mutex across I/O, releasing the local claim if the future is dropped before completion.
    pub async fn claim_replay_async(&self, scope: &str, key: &[u8], ttl: u64) -> Option<bool> {
        static REPLAY_TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let (store, digest, now, until, expired) = match self.prep_replay(scope, key, ttl) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let mut claim = LocalClaim(&self.replays, scope, key, until, true);
        let _turn = REPLAY_TURNS.acquire().await.ok()?;
        let won = st::host_claim_replay(&store, digest, now, until, expired).await;
        let won = judged(won);
        claim.4 = won.is_none();
        won
    }

    /// Signs the `/info` `EngineIdentityProof` statement under the `auth.signing_key`-derived Ed25519 key.
    pub fn engine_identity_proof(
        &self,
        deployment_id: &str,
        node_id: &str,
        incarnation: &str,
        observed_at_ms: u64,
    ) -> Option<(String, String, String)> {
        let signer = self.signer.load();
        let stmt =
            format!("busbar-engine-identity/v1\n{deployment_id}\n{node_id}\n{incarnation}\n{observed_at_ms}");
        Some(signer.as_deref()?.sign_engine_identity(stmt.as_bytes()))
    }

    fn purge_tickets_for_key(&self, id: &str) {
        locked(&self.tickets).retain(|_, ticket| ticket.key.as_deref() != Some(id));
    }

    pub fn revoke_with(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
    ) -> Result<Option<Key>, String> {
        self.revoke_checked(id, audit, |_| Ok::<(), std::convert::Infallible>(()))
            .map(|opt| {
                opt.map(|res| match res {
                    Ok(key) => key,
                    Err(never) => match never {},
                })
            })
    }

    pub fn revoke_checked<E>(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
        mut allow: impl FnMut(&Key) -> Result<(), E>,
    ) -> Result<Option<Result<Key, E>>, String> {
        let res = format!("key:{id}");
        let out = self.mutate_with(
            audit.map(|(l, a)| (l, "key.revoke", res.as_str(), a)),
            |rows, _, _| {
                let Some(key) = rows.iter_mut().find(|key| key.id == id) else {
                    return Ok((None, false));
                };
                if let Err(refused) = allow(key) {
                    return Ok((Some(Err(refused)), false));
                }
                key.revoked = true;
                key.enabled = false;
                key.revoked_at = key.revoked_at.or_else(|| Some(now_s()));
                Ok((Some(Ok(key.clone())), true))
            },
        )?;
        if matches!(out, Some(Ok(_))) {
            self.purge_tickets_for_key(id);
        }
        Ok(out)
    }

    fn change_key<E>(
        &self,
        id: &str,
        action: &str,
        audit: Option<KeyAudit<'_>>,
        guard: Option<st::HostCasGuard<'_>>,
        mut change: impl FnMut(&mut Key) -> Result<(), E>,
    ) -> Result<Option<Result<Key, E>>, String> {
        let res = format!("key:{id}");
        let out = self.mutate_guarded(
            audit.map(|(l, a)| (l, action, res.as_str(), a, None)),
            guard,
            |rows, _, _| {
                let Some(key) = rows
                    .iter_mut()
                    .find(|k| k.id == id && k.deleted_at.is_none())
                else {
                    return Ok((None, false));
                };
                let now = now_s();
                let (was_live, was_in) = (key.live(now), key.group.clone());
                if let Err(e) = change(key) {
                    return Ok((Some(Err(e)), false));
                }
                let changed = key.clone();
                // A key that newly takes a slot of its group is held to the cap; one that already had it is not.
                if changed.live(now) && !(was_live && was_in == changed.group) {
                    self.check_group_cap(rows, id, changed.group.as_deref())?;
                }
                Ok((Some(Ok(changed)), true))
            },
        )?;
        if let Some(Ok(ref changed)) = out {
            if !changed.live(now_s()) {
                self.purge_tickets_for_key(id);
            }
        }
        Ok(out)
    }

    /// Applies `change` to the key `id` (not deleted). Returning `Err` aborts with no state change.
    pub fn try_change<E>(
        &self,
        id: &str,
        change: impl FnMut(&mut Key) -> Result<(), E>,
    ) -> Result<Option<Result<Key, E>>, String> {
        self.change_key(id, "key.patch", None, None, change)
    }

    pub fn try_change_guarded<E>(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
        guard: Option<st::HostCasGuard<'_>>,
        change: impl FnMut(&mut Key) -> Result<(), E>,
    ) -> Result<Option<Result<Key, E>>, String> {
        self.change_key(id, "key.patch", audit, guard, change)
    }

    /// Applies `change` to the key `id` (not deleted). The key as changed, when it exists.
    pub fn change(
        &self,
        id: &str,
        mut change: impl FnMut(&mut Key),
    ) -> Result<Option<Key>, String> {
        self.try_change(id, |k| {
            change(k);
            Ok::<(), std::convert::Infallible>(())
        })
        .map(|o| o.map(|r| r.unwrap_or_else(|e| match e {})))
    }

    pub fn delete_with(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
    ) -> Result<Option<Key>, String> {
        self.delete_checked(id, audit, |_| Ok::<(), std::convert::Infallible>(()))
            .map(|o| o.map(|r| r.unwrap_or_else(|e| match e {})))
    }

    /// [`Self::delete_with`] once `admit` accepts the stored row, judged inside the same store mutation.
    pub fn delete_checked<E>(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
        mut admit: impl FnMut(&Key) -> Result<(), E>,
    ) -> Result<Option<Result<Key, E>>, String> {
        let res = format!("key:{id}");
        let has_store = locked(&self.store).is_some();
        let out = self.mutate_guarded_ext(
            audit.map(|(l, a)| (l, "key.delete", res.as_str(), a, None)),
            None,
            0,
            |rows, _, issued, tombstone| {
                let Some(k) = rows
                    .iter_mut()
                    .find(|k| k.id == id && k.deleted_at.is_none())
                else {
                    return Ok((None, false));
                };
                if let Err(e) = admit(k) {
                    return Ok((Some(Err(e)), false));
                }
                k.deleted_at = Some(now_s());
                k.enabled = false;
                let tomb = k.clone();
                if has_store {
                    rows.retain(|r| r.id != id);
                    *tombstone = Some(tomb.clone());
                }
                issued.retain(|i| i.key != id);
                Ok((Some(Ok(tomb)), true))
            },
        )?;
        if matches!(out, Some(Ok(_))) {
            self.purge_tickets_for_key(id);
        }
        Ok(out)
    }

    impl_one! {
        pub fn rotate_with(&self, id: &str, audit: Option<KeyAudit<'_>>) -> Result<Option<(Key, String)>, String> { self.rotate_checked(id, audit, |_| Ok::<(), std::convert::Infallible>(())).map(|o| { o.map(|r| { let (key, token, _) = r.unwrap_or_else(|e| match e {}); (key, token.into_string()) }) }) }
    }

    /// Rotates key `id` once `admit` accepts the stored row, judged inside the same store mutation. Answers the key,
    /// its new token and the expiry that token is signed with, which can be earlier than the row's.
    pub fn rotate_checked<E>(
        &self,
        id: &str,
        audit: Option<KeyAudit<'_>>,
        mut admit: impl FnMut(&Key) -> Result<(), E>,
    ) -> Result<Option<Result<Rotated, E>>, String> {
        let fresh_gen = generation()?;
        let res = format!("key:{id}");
        let out = self.mutate_with(
            audit.map(|(l, a)| (l, "key.rotate", res.as_str(), a)),
            |rows, _, _| {
                // Check key existence before signing key so unknown keys return 404.
                let Some(key) = rows
                    .iter_mut()
                    .find(|key| key.id == id && key.deleted_at.is_none())
                else {
                    return Ok((None, false));
                };
                if let Err(e) = admit(key) {
                    return Ok((Some(Err(e)), false));
                }
                let signer = self.signer("cannot rotate a signed-token key")?;
                key.generation.clone_from(&fresh_gen);
                let now = now_s();
                key.rotated_at = Some(now);
                key.rotation_count = key.rotation_count.saturating_add(1);
                let row_exp = key.expires_at.unwrap_or(u64::MAX);
                let exp = row_exp.min(now.saturating_add(KEY_TTL_S));
                let aud = key.audience.as_deref();
                let token = signer.mint_for(&key.id, exp, &key.generation, aud);
                Ok((Some(Ok((key.clone(), token.into(), exp))), true))
            },
        )?;
        if matches!(out, Some(Ok(_))) {
            self.purge_tickets_for_key(id);
        }
        Ok(out)
    }

    /// What an answer admitted on the key `id` stands on: the generation its credential was verified at (`held`), the
    /// key's group, and the delegated token ids it came through (none for a key's own token).
    pub(crate) fn admission(&self, id: &str, held: &Held, ids: &[String]) -> Option<Admission> {
        let index = self.index.load();
        let key = &index.get(id)?.key;
        Some(Admission {
            id: key.id.clone(),
            generation: held.g.clone(),
            group: key.group.clone(),
            ids: ids.to_vec(),
        })
    }

    pub(crate) fn lost(
        &self,
        admitted: &Admission,
        walked: Option<(&str, &str)>,
        now: u64,
    ) -> Option<&'static str> {
        if self.any_revoked(&admitted.ids) {
            return Some("revoked");
        }
        let index = self.index.load();
        let Some(entry) = index.get(&admitted.id) else {
            return Some("deleted");
        };
        let key = &entry.key;
        let narrowed = walked.is_some_and(|(term, name)| !entry.grants.permits(term, name));
        let why = if key.revoked {
            "revoked"
        } else if key.deleted_at.is_some() {
            "deleted"
        } else if !key.enabled {
            "disabled"
        } else if key.generation != admitted.generation {
            "rotated"
        } else if key.expires_at.is_some_and(|at| at <= now) {
            "expired"
        } else if key.group != admitted.group {
            "regrouped"
        } else if narrowed {
            "narrowed"
        } else {
            return None;
        };
        Some(why)
    }
}

/// What a live answer was admitted on: the key, the generation its credential was verified at, its group then, and
/// the delegated token ids it came through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) id: String,
    generation: String,
    group: Option<String>,
    ids: Vec<String>,
}

/// Why a self-serve mint did not issue: a hold (its coded words, BUSBAR-4043, and the `key:<id>#<reason>` its audit row
/// names) or a failure (no signing key, no random source).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfMint {
    Held(&'static str, String),
    Failed(String),
}

const SELF_DISABLED: &str = "BUSBAR-4043: your self-serve key is on hold: an administrator disabled it; ask your Busbar \
     administrator to re-enable or delete it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043";
const SELF_EXPIRED: &str = "BUSBAR-4043: your self-serve key is on hold: it has expired; ask your Busbar administrator to \
     give it a later expiry or delete it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-4043";
const SELF_REVOKED: &str = "BUSBAR-4043: your self-serve key is on hold: an administrator revoked it, and a revoked key \
     is never re-enabled; ask your Busbar administrator to delete it so your next sign-in issues a new key. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4043";
const SELF_OTHER_PROVIDER: &str = "BUSBAR-4043: your self-serve key is on hold: it was issued through a different \
     sign-in provider; sign in with that provider, or ask your Busbar administrator to delete it. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-4043";

/// One credential core issued for a key. Its secret is never printed.
#[derive(Clone)]
struct Issued {
    key: String,
    kind: String,
    public_id: String,
    secret: SecureVec,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("key", &self.key)
            .field("kind", &self.kind)
            .field("public_id", &self.public_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// `count` symbols of `alphabet`, each drawn from `busbar_crypto` randomness with equal weight (a byte past the
/// alphabet's last whole multiple is drawn again).
fn draw(alphabet: &str, count: usize) -> Result<SecureString, String> {
    let symbols: Vec<char> = alphabet.chars().collect();
    let len = symbols.len();
    if !(2..=256).contains(&len) {
        return Err("an issued shape's alphabet cannot be drawn from".to_owned());
    }
    let limit = 256 - 256 % len;
    let mut out = SecureString::with_capacity(count);
    while out.chars().count() < count {
        let bytes =
            busbar_crypto::random::<32>().map_err(|e| format!("CSPRNG unavailable: {e:?}"))?;
        for byte in bytes {
            let byte = usize::from(byte);
            if byte < limit && out.chars().count() < count {
                if let Some(symbol) = symbols.get(byte % len) {
                    out.push(*symbol);
                }
            }
        }
    }
    Ok(out)
}

impl_one! {
    /// Why the self-serve key `key` is on hold for a caller of `provider`: what the caller is told, and its audit row's reason.
    fn hold_of(key: &Key, provider: &str) -> Option<(&'static str, &'static str)> { if key.idp.as_ref().is_some_and(|(p, _)| !p.is_empty() && p != provider) { Some((SELF_OTHER_PROVIDER, "other_provider")) } else if key.revoked { Some((SELF_REVOKED, "revoked")) } else if !key.enabled { Some((SELF_DISABLED, "disabled")) } else if key.expires_at.is_some_and(|at| now_s() >= at) { Some((SELF_EXPIRED, "expired")) } else { None } }
    /// Whether a replay claim was won; one the Store could not judge is `None`, and why is said.
    fn judged(won: Result<bool, String>) -> Option<bool> { won.map_err(|why| crate::pipeline::warn(&format!("a replay claim could not be recorded: {why}"))).ok() }
    /// A fresh key generation: 16 random bytes as hex.
    fn generation() -> Result<String, String> { busbar_crypto::random::<16>().map(|bytes| hex_lower(&bytes)).map_err(|e| format!("CSPRNG unavailable: {e:?}")) }
}

fn encode_state(
    rows: &[Key],
    revoked: &[(String, u64)],
    issued: &[Issued],
    sealer: Option<&crate::atrest::Sealer>,
) -> Result<Vec<u8>, String> {
    use busbar_plugin_sdk::json;
    let now = now_s();
    let keys: Vec<json::Value> = rows
            .iter()
            .map(|k| {
                let grants: Vec<_> = k.grants.iter().map(|(a, b)| json::json!([a, b])).collect();
                let idp = k.idp.as_ref().map(|(p, s)| json::json!([p, s]));
                json::json!({
                    "id": k.id, "name": k.name, "admin": k.admin, "admin_verbs": k.admin_verbs,
                    "group": k.group, "audience": k.audience, "grants": grants, "labels": k.labels,
                    "created_at": k.created_at, "revoked": k.revoked, "enabled": k.enabled,
                    "expires_at": k.expires_at, "deleted_at": k.deleted_at, "idp": idp, "generation": k.generation,
                    "rotated_at": k.rotated_at, "rotation_count": k.rotation_count,
                    "revoked_at": k.revoked_at,
                })
            })
            .collect();
    let rev: Vec<json::Value> = revoked
        .iter()
        .filter(|(_, exp)| *exp > now)
        .map(|(id, exp)| json::json!([id, exp]))
        .collect();
    let mut iss = Vec::with_capacity(issued.len());
    for c in issued {
        let sealer = sealer.ok_or_else(|| {
            "issued credential cannot be persisted without auth.signing_key".to_owned()
        })?;
        let env = sealer.seal_credential([&c.key, "", &c.kind, &c.public_id], &c.secret)?;
        iss.push(json::json!([c.key, c.kind, c.public_id, env]));
    }
    json::to_vec(&json::json!({"keys": keys, "revoked": rev, "issued": iss}))
        .map_err(|e| format!("key table encode failed: {e}"))
}

type DecodedState = (Vec<Key>, Vec<(String, u64)>, Vec<Issued>);

fn decode_state(
    raw: &[u8],
    sealers: &[crate::atrest::Sealer],
    fenced: bool,
) -> Result<DecodedState, String> {
    use busbar_plugin_sdk::json;
    fn opt_v<'a>(item: &'a json::Value, f: &str) -> Option<&'a json::Value> {
        item.get(f).filter(|v| !v.is_null())
    }
    fn arr_of<'a>(v: &'a json::Value, f: &str) -> Result<&'a json::Array, String> {
        v.as_array().ok_or_else(|| format!("corrupt key row: {f}"))
    }
    let val = json::parse_value(raw).map_err(|e| format!("corrupt key table JSON: {e}"))?;
    let req_arr = |k: &str| {
        val.get(k)
            .and_then(json::Value::as_array)
            .ok_or_else(|| format!("corrupt key table: {k}"))
    };
    let (arr, rev_arr, iss_arr) = if let Some(arr) = val.as_array() {
        (arr, None, None)
    } else if val.as_object().is_some() {
        (
            req_arr("keys")?,
            Some(req_arr("revoked")?),
            Some(req_arr("issued")?),
        )
    } else {
        return Err("corrupt key table: expected JSON array or object".to_owned());
    };
    let req_str = |v: Option<&json::Value>, f: &str| {
        v.and_then(json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("corrupt key row: {f}"))
    };
    let opt_str =
        |item: &json::Value, f: &str| opt_v(item, f).map(|v| req_str(Some(v), f)).transpose();
    let opt_u64 = |item: &json::Value, f: &str| {
        opt_v(item, f)
            .map(|v| v.as_u64().ok_or_else(|| format!("corrupt key row: {f}")))
            .transpose()
    };
    let pair_str = |v: &json::Value, f: &str| -> Result<(String, String), String> {
        let a = arr_of(v, f)
            .ok()
            .filter(|a| a.len() == 2)
            .ok_or_else(|| format!("corrupt key row: {f}"))?;
        Ok((req_str(a.first(), f)?, req_str(a.get(1), f)?))
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if item.as_object().is_none() {
            return Err("corrupt key row: expected object".to_owned());
        }
        let (mut grants, mut labels, mut admin_verbs, mut idp) =
            (Vec::new(), std::collections::BTreeMap::new(), None, None);
        if let Some(v) = opt_v(item, "grants") {
            grants = arr_of(v, "grants")?
                .iter()
                .map(|p| pair_str(p, "grant"))
                .collect::<Result<_, _>>()?;
        }
        if let Some(v) = opt_v(item, "labels") {
            let obj = v
                .as_object()
                .ok_or_else(|| "corrupt key row: labels".to_owned())?;
            labels = obj
                .iter()
                .map(|(k, v)| Ok((k.to_owned(), req_str(Some(v), "label")?)))
                .collect::<Result<_, String>>()?;
        }
        if let Some(v) = opt_v(item, "admin_verbs") {
            admin_verbs = Some(
                arr_of(v, "admin_verbs")?
                    .iter()
                    .map(|e| req_str(Some(e), "admin_verbs"))
                    .collect::<Result<_, _>>()?,
            );
        }
        if let Some(v) = opt_v(item, "idp") {
            idp = Some(pair_str(v, "idp")?);
        }
        let req_bool = |f: &str| {
            item.get(f)
                .and_then(json::Value::as_bool)
                .ok_or_else(|| format!("corrupt key row: {f}"))
        };
        let revoked = req_bool("revoked")?;
        let deleted_at = opt_u64(item, "deleted_at")?;
        let enabled = req_bool("enabled")? && !revoked && deleted_at.is_none();
        out.push(Key {
            id: req_str(item.get("id"), "id")?,
            name: opt_str(item, "name")?.unwrap_or_default(),
            admin: opt_str(item, "admin")?,
            admin_verbs,
            group: opt_str(item, "group")?,
            audience: opt_str(item, "audience")?,
            grants,
            labels,
            created_at: opt_u64(item, "created_at")?.unwrap_or(0),
            revoked,
            enabled,
            expires_at: opt_u64(item, "expires_at")?,
            deleted_at,
            idp,
            generation: req_str(item.get("generation"), "generation")?,
            rotated_at: opt_u64(item, "rotated_at")?,
            rotation_count: opt_u64(item, "rotation_count")?.unwrap_or(0),
            revoked_at: opt_u64(item, "revoked_at")?,
        });
    }
    let revoked = rev_arr
        .into_iter()
        .flatten()
        .map(|p| {
            let a = arr_of(p, "revoked")?;
            let (Some(id), Some(exp), None) = (a.first(), a.get(1), a.get(2)) else {
                return Err("corrupt delegate revocation".to_owned());
            };
            let exp = exp
                .as_u64()
                .ok_or_else(|| "corrupt delegate revocation expiry".to_owned())?;
            Ok((req_str(Some(id), "revoked id")?, exp))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let issued = iss_arr
        .into_iter()
        .flatten()
        .map(|item| {
            let a = arr_of(item, "issued")?;
            let (Some(k), Some(kind), Some(pub_id), Some(sec), None) =
                (a.first(), a.get(1), a.get(2), a.get(3), a.get(4))
            else {
                return Err("corrupt issued credential".to_owned());
            };
            let key = req_str(Some(k), "issued key")?;
            let kind = req_str(Some(kind), "issued kind")?;
            let public_id = req_str(Some(pub_id), "issued public_id")?;
            let raw_secret = req_str(Some(sec), "issued secret")?;
            let secret = if raw_secret.starts_with(crate::atrest::AEAD) {
                let meta = [key.as_str(), "", kind.as_str(), public_id.as_str()];
                sealers
                    .iter()
                    .find_map(|s| s.open_credential(meta, &raw_secret))
                    .ok_or_else(|| {
                        "issued credential cannot be opened under configured auth.signing_key"
                            .to_owned()
                    })?
            } else if fenced {
                return Err(
                    "plaintext issued credential refused after at-rest sealing fence".to_owned(),
                );
            } else {
                busbar_plugin_sdk::codec::hex_decode(raw_secret.as_bytes())
                    .ok_or_else(|| "corrupt issued hex".to_owned())?
            };
            Ok(Issued {
                key,
                kind,
                public_id,
                secret,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((out, revoked, issued))
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    #[test]
    fn a_revoked_target_owner_no_longer_stands() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, _) = keys.mint(Mint::default()).expect("key");
        assert!(keys.subject_stands(&key.id));
        keys.revoke(&key.id).expect("revoke").expect("known key");
        assert!(!keys.subject_stands(&key.id));
    }

    #[test]
    fn responders_never_receive_credentials() {
        let mut head = Reply::new();
        for name in [
            "Authorization",
            "COOKIE",
            KEY_FIELDS[0],
            KEY_FIELDS[1],
            "accept",
        ] {
            head.put_pair(g::PAIR, name, b"value").expect("header");
        }
        let safe = responder_head(Records::new(head.as_bytes()));
        assert_eq!(safe.headers.len(), 1);
        assert_eq!(safe.headers[0].name.get(), "accept");
    }

    fn head(authorization: Option<&str>) -> Reply {
        let mut head = Reply::new();
        head.put_text(g::H_METHOD, "POST")
            .and_then(|()| head.put_text(g::H_PATH, "/v1/chat/completions"))
            .expect("fits");
        if let Some(line) = authorization {
            head.put_pair(g::PAIR, "Authorization", line.as_bytes())
                .expect("fits");
        }
        head
    }

    #[test]
    fn a_minted_key_verifies_until_revoked_and_a_forged_one_never() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, token) = keys
            .mint(Mint {
                name: "k".into(),
                admin: Some("full".into()),
                ..Mint::default()
            })
            .expect("mints");
        assert!(token.starts_with("bbk_"));
        assert_eq!(
            keys.verify(&token),
            Some((key.id.clone(), Some("full".into())))
        );
        assert_eq!(keys.verify(&format!("{token}x")), None);
        assert_eq!(keys.verify("bbk_not.a.signed.key"), None);
        assert!(keys
            .revoke(&key.id)
            .expect("revokes")
            .is_some_and(|k| k.revoked));
        assert_eq!(keys.verify(&token), None);
    }

    #[test]
    fn the_keys_chain_verifies_a_key_and_refuses_anything_else() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, token) = keys.mint(Mint::default()).expect("mints");
        let chain = Chain(vec![Link::Keys]);
        let judge =
            |line: Option<&str>| chain.authenticate(Records::new(head(line).as_bytes()), &keys);
        let judged = judge(Some(format!("Bearer {token}").as_str()));
        assert!(
            matches!(&judged, Outcome::Verified(Principal::Key { id, admin: None, .. }) if *id == key.id),
            "{judged:?}"
        );
        assert_eq!(judge(None), Outcome::Unverified { presented: false });
        assert_eq!(
            judge(Some("Bearer bbk_not_a_key_anyone_issued")),
            Outcome::Unverified { presented: true }
        );
        assert_eq!(
            judge(Some("Bearer ek_not_a_ticket_anyone_minted")),
            Outcome::Unverified { presented: true }
        );
    }

    #[test]
    fn anonymous_verifies_every_caller_that_reaches_it() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let chain = Chain::default();
        assert_eq!(
            chain.authenticate(Records::new(head(Some("Bearer bench")).as_bytes()), &keys),
            Outcome::Verified(Principal::Anonymous)
        );
    }

    #[test]
    fn with_no_signing_key_nothing_is_minted_rotated_or_verified() {
        let keys = Keys::default();
        assert!(keys.mint(Mint::default()).is_err());
        assert_eq!(keys.rotate("vk_none").ok(), Some(None));
        let signed = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, token) = signed.mint(Mint::default()).expect("mints");
        assert_eq!(keys.verify(&token), None);
        // A reload that names no signing key: the key's token verifies no more and it cannot be rotated.
        signed.resign(None);
        assert_eq!(signed.verify(&token), None);
        assert!(signed.rotate(&key.id).is_err());
    }

    #[test]
    fn a_padded_token_is_refused() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (key, token) = keys.mint(Mint::default()).expect("mints");
        assert_eq!(keys.verify(&token).map(|(id, _)| id), Some(key.id));
        assert_eq!(keys.verify(&format!("{token}==")), None);
        let (payload, signature) = token.split_once('.').expect("two segments");
        assert_eq!(keys.verify(&format!("{payload}=.{signature}")), None);
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    fn signed() -> Keys {
        Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok())
    }

    #[test]
    fn an_admin_keys_answer_holds_no_data_plane_grant() {
        let keys = signed();
        let (key, token) = keys
            .mint(Mint {
                admin: Some("full".into()),
                grants: vec![("allowed_pools".into(), r#"["*"]"#.into())],
                ..Mint::default()
            })
            .expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        let admitted = keys.admission(&key.id, &held, &[]).expect("admitted");
        assert_eq!(
            keys.lost(&admitted, Some(("pools", "e2e")), now_s()),
            Some("narrowed")
        );
        assert!(!key.data_grants().holds("pools"));
    }

    #[test]
    fn an_answer_stands_on_the_generation_its_token_was_verified_at() {
        let keys = signed();
        let (key, token) = keys.mint(Mint::default()).expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        let admitted = keys.admission(&key.id, &held, &[]).expect("admitted");
        assert_eq!(keys.lost(&admitted, None, now_s()), None);
        let stale = Held {
            g: "an earlier generation".into(),
            exp: held.exp,
        };
        let admitted = keys.admission(&key.id, &stale, &[]).expect("admitted");
        assert_eq!(keys.lost(&admitted, None, now_s()), Some("rotated"));
    }

    #[test]
    fn a_mint_expiry_is_the_rows() {
        let keys = signed();
        let at = now_s() + 60;
        let (key, _) = keys
            .mint(Mint {
                exp: Some(at),
                ..Mint::default()
            })
            .expect("mints");
        assert_eq!(key.expires_at, Some(at));
        assert_eq!(keys.deadline(&key.id), Some(at));
    }

    #[test]
    fn a_delegate_revoked_by_id_is_refused_and_ends_its_answers() {
        let secret = [7u8; 32];
        let keys = signed();
        let (root, token) = keys.mint(Mint::default()).expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        let now = now_s();
        let j = crate::tokens::testing::id(&secret, &root.id, None, now + 600);
        let bbd = crate::tokens::testing::delegate(
            &secret,
            &format!(
                r#""v":1,"sub":"{}","g":"{}","j":"{j}","sc":{{"pool":["e2e"]}},"iat":{now},"exp":{}"#,
                root.id,
                held.g,
                now + 600
            ),
        );
        let (id, delegate) = keys.verify_delegate(&bbd).expect("the delegate verifies");
        assert_eq!(id, root.id);
        let admitted = keys.admission(&id, &held, &delegate.ids).expect("admitted");
        assert_eq!(keys.lost(&admitted, None, now), None);
        let caller = Principal::Key {
            id: root.id.clone(),
            admin: None,
            held: held.clone(),
        };
        assert!(!keys.revoke_delegate(&Principal::Anonymous, &j).expect("ok"));
        assert!(!keys.revoke_delegate(&caller, "dt_forged").expect("ok"));
        assert!(keys.revoke_delegate(&caller, &j).expect("ok"));
        assert!(keys.verify_delegate(&bbd).is_none());
        assert_eq!(keys.lost(&admitted, None, now), Some("revoked"));
    }

    #[tokio::test]
    async fn revoke_delegate_async_runs_off_worker_and_revokes() {
        let secret = [7u8; 32];
        let keys = Arc::new(signed());
        let (root, token) = keys.mint(Mint::default()).expect("mints");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        let now = now_s();
        let j = crate::tokens::testing::id(&secret, &root.id, None, now + 600);
        let bbd = crate::tokens::testing::delegate(
            &secret,
            &format!(
                r#""v":1,"sub":"{}","g":"{}","j":"{j}","sc":{{"pool":["e2e"]}},"iat":{now},"exp":{}"#,
                root.id,
                held.g,
                now + 600
            ),
        );
        let (id, delegate) = keys.verify_delegate(&bbd).expect("verifies");
        let admitted = keys.admission(&id, &held, &delegate.ids).expect("admitted");
        let caller = Principal::Key {
            id: root.id.clone(),
            admin: None,
            held,
        };
        assert!(!keys
            .revoke_delegate_async(&Principal::Anonymous, &j)
            .await
            .expect("ok"));
        assert!(!keys
            .revoke_delegate_async(&caller, "dt_forged")
            .await
            .expect("ok"));

        // Hold persist_lock on a background thread briefly and verify the current-thread Tokio
        // worker stays responsive to sibling tasks while revoke_delegate_async waits off-worker.
        let holder = Arc::clone(&keys);
        let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let guard_thread = std::thread::spawn(move || {
            let _g = locked(&holder.persist_lock);
            let _ = locked_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
        });
        let _ = locked_rx.await;

        let keys_rev = Arc::clone(&keys);
        let rev_task =
            tokio::spawn(async move { keys_rev.revoke_delegate_async(&caller, &j).await });
        tokio::task::yield_now().await;
        let sibling = tokio::spawn(async { 42u32 });
        assert_eq!(sibling.await.expect("sibling ran without stall"), 42);
        // The sibling ran while the lock was still held, so the revoke waits off this worker.
        assert!(!rev_task.is_finished(), "the revoke held the worker");
        assert!(keys.persist_lock.try_lock().is_err(), "the lock was let go");
        let _ = release_tx.send(());
        let _ = guard_thread.join();

        assert!(rev_task.await.expect("join").expect("revoked"));
        assert!(keys.verify_delegate(&bbd).is_none());
        assert_eq!(keys.lost(&admitted, None, now), Some("revoked"));
    }

    #[test]
    fn a_verified_key_states_what_it_was_verified_at() {
        let keys = signed();
        let (key, token) = keys.mint(Mint::default()).expect("mints");
        let chain = Chain(vec![Link::Keys]);
        let mut head = busbar_plugin_sdk::records::Reply::new();
        busbar_plugin_sdk::records::Writer::put_pair(
            &mut head,
            busbar_plugin_sdk::records::tag::PAIR,
            "authorization",
            format!("Bearer {token}").as_bytes(),
        )
        .expect("a head");
        let judged = chain.authenticate(Records::new(head.as_bytes()), &keys);
        assert!(
            matches!(&judged, Outcome::Verified(Principal::Key { id, admin: None, held }) if *id == key.id && held.exp > now_s()),
            "{judged:?}"
        );
        // The data path walks the chain without blocking a worker: an issued credential's replay claim is awaited.
        let walked = crate::journal::fixture::run(chain.authenticate_async(
            Records::new(head.as_bytes()),
            &[],
            "",
            &[],
            &keys,
        ));
        assert!(
            matches!(&walked, Outcome::Verified(Principal::Key { id, .. }) if *id == key.id),
            "{walked:?}"
        );
    }
}

#[cfg(test)]
mod keys_stale_tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    /// A verifier whose keys are stale until its refresh lands; the refresh parks its thread until released.
    mod fx {
        use busbar_plugin_sdk::auth::{self, AuthReq};
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Out, Reply, Writer as _};
        use busbar_plugin_sdk::Auth;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        pub(super) static RELEASED: AtomicBool = AtomicBool::new(false);
        pub(super) static FRESH: AtomicBool = AtomicBool::new(false);
        pub(super) static REFRESHES: AtomicUsize = AtomicUsize::new(0);

        pub(super) struct StaleAuth;

        impl Open for StaleAuth {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(auth::M_VERIFY | auth::M_REFRESH);
                d.schema(r#"{"type":"object"}"#);
            }
        }

        impl Auth for StaleAuth {
            fn verify(&self, _h: &Host, _req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                if !FRESH.load(Ordering::SeqCst) {
                    return Err(Fail::refused(auth::KEYS_STALE));
                }
                out.put_text(g::ID_SUBJECT, "alice")?;
                Ok(())
            }

            async fn refresh(&self, _h: &'static Host) -> Result<Reply, Fail> {
                REFRESHES.fetch_add(1, Ordering::SeqCst);
                for _ in 0..1500 {
                    if RELEASED.load(Ordering::SeqCst) {
                        FRESH.store(true, Ordering::SeqCst);
                        return Ok(Reply::new());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(Fail::refused(auth::KEYS_STALE))
            }
        }

        busbar_plugin_sdk::plugin!(Auth, StaleAuth, name: "engine-fixture-keys-stale");
    }

    /// The fixture's switches are the process's: one test at a time holds them.
    static SERIAL: Mutex<()> = Mutex::new(());

    fn stale_chain() -> Chain {
        fx::RELEASED.store(false, Ordering::SeqCst);
        fx::FRESH.store(false, Ordering::SeqCst);
        fx::REFRESHES.store(0, Ordering::SeqCst);
        let linked = busbar_host::Linked {
            alias: "engine-fixture-keys-stale",
            plugin: &fx::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit stale fixture");
        let member = Member::Provider {
            name: "idp".to_owned(),
            module: "engine-fixture-keys-stale".to_owned(),
            settings: Some("{}".to_owned().into()),
        };
        let (chain, _) = Chain::open(&[image], &[member], None, None, &|_| 0).expect("open chain");
        chain
    }

    fn auth_of(chain: &Chain) -> &Arc<Auth> {
        match chain.0.as_slice() {
            [Link::Plugin { auth, .. }] => auth,
            other => panic!("expected one plugin link, got {other:?}"),
        }
    }

    fn in_flight(auth: &Auth) -> bool {
        auth.refreshed_at.load(Ordering::Acquire) == REFRESHING
    }

    fn bearer() -> Reply {
        let mut head = Reply::new();
        head.put_pair(g::PAIR, "authorization", b"Bearer opaque")
            .expect("fits");
        head
    }

    fn is_alice(outcome: &Outcome) -> bool {
        matches!(outcome, Outcome::Verified(Principal::Identity { subject, .. }) if subject == "alice")
    }

    #[test]
    fn a_stale_key_refresh_never_blocks_its_caller_and_is_single_flight() {
        let _serial = locked(&SERIAL);
        let (chain, keys, head) = (stale_chain(), Keys::default(), bearer());
        let judge = || chain.authenticate(Records::new(head.as_bytes()), &keys);
        for _ in 0..8 {
            assert_eq!(judge(), Outcome::Unverified { presented: true });
        }
        // Every caller has its answer while the one refresh they started is still parked.
        assert!(in_flight(auth_of(&chain)), "a caller waited");
        fx::RELEASED.store(true, Ordering::SeqCst);
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while in_flight(auth_of(&chain)) {
            assert!(std::time::Instant::now() < until, "never ended");
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(fx::REFRESHES.load(Ordering::SeqCst), 1);
        assert!(is_alice(&judge()), "refreshed keys judge it");
        // Stale again within the interval: declined.
        fx::FRESH.store(false, Ordering::SeqCst);
        assert_eq!(judge(), Outcome::Unverified { presented: true });
        assert!(!in_flight(auth_of(&chain)));
        assert_eq!(fx::REFRESHES.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn the_data_path_awaits_a_stale_key_refresh_without_stalling_its_worker() {
        let _serial = locked(&SERIAL);
        let (chain, keys, head) = (stale_chain(), Keys::default(), bearer());
        let records = Records::new(head.as_bytes());
        let rt = busbar_host::rt::current_thread().expect("rt");
        let (outcome, beside) = rt.block_on(async {
            let judged = chain.authenticate_async(records, &[], "", &[], &keys);
            // Only a worker the walk gave back can run this and release the refresh it awaits.
            let sibling = async {
                let beside = in_flight(auth_of(&chain));
                fx::RELEASED.store(true, Ordering::SeqCst);
                beside
            };
            tokio::join!(judged, sibling)
        });
        assert!(beside, "the worker was held until the refresh ended");
        assert!(is_alice(&outcome), "{outcome:?}");
        assert_eq!(fx::REFRESHES.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod self_serve_tests {
    use super::*;
    use busbar_plugin_sdk::host_side::codec::auth::IssuedShape;

    fn signed() -> Keys {
        Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok())
    }

    fn grants() -> Vec<(String, String)> {
        vec![("allowed_pools".into(), r#"["e2e"]"#.into())]
    }

    #[test]
    fn a_self_serve_identity_holds_one_key_and_a_held_one_is_refused() {
        let keys = signed();
        let exp = now_s() + 600;
        let (first, token) = keys
            .issue_self(("okta", "alice"), grants(), "user:alice".into(), exp)
            .expect("issues");
        assert_eq!(first.group.as_deref(), Some("user:alice"));
        assert_eq!(first.idp, Some(("okta".into(), "alice".into())));
        assert_eq!(
            keys.verify(&token).map(|(id, _)| id),
            Some(first.id.clone())
        );
        let (again, _) = keys
            .issue_self(("okta", "alice"), grants(), "user:alice".into(), exp)
            .expect("re-issues");
        assert_eq!(again.id, first.id, "a re-login returns the same key");
        assert_eq!(keys.list().len(), 1);
        assert!(matches!(
            keys.issue_self(("google", "alice"), grants(), "user:alice".into(), exp),
            Err(SelfMint::Held(words, _)) if words.contains("different sign-in provider")
        ));
        keys.change(&first.id, |key| key.enabled = false)
            .expect("changes");
        assert!(matches!(
            keys.issue_self(("okta", "alice"), grants(), "user:alice".into(), exp),
            Err(SelfMint::Held(words, _)) if words.contains("disabled it")
        ));
        assert!(matches!(
            Keys::default().issue_self(("okta", "bob"), grants(), "user:bob".into(), exp),
            Err(SelfMint::Failed(_))
        ));
    }

    #[test]
    fn an_issued_credential_is_drawn_in_its_shape_and_looked_up_by_its_owner() {
        let keys = signed();
        let shape = IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                .into(),
        };
        let (key, _, (public_id, secret)) = keys
            .mint_issuing(Mint::default(), "sigv4", &shape)
            .expect("mints");
        assert_eq!(public_id.len(), 20);
        assert!(public_id.starts_with("AKIA"));
        assert!(public_id[4..]
            .chars()
            .all(|c| shape.id_alphabet.contains(c)));
        assert_eq!(secret.len(), 40);
        assert!(secret.chars().all(|c| shape.secret_alphabet.contains(c)));
        assert_eq!(keys.issued_secret("sigv4", &public_id), secret.as_bytes());
        assert!(keys.issued_secret("other", &public_id).is_empty());
        assert!(keys.issued_secret("sigv4", "AKIAUNKNOWN").is_empty());
        assert_eq!(
            keys.issued_owner("sigv4", &public_id).map(|(id, _, _)| id),
            Some(key.id.clone())
        );
        keys.revoke(&key.id).expect("revokes");
        assert!(keys.issued_secret("sigv4", &public_id).is_empty());
        assert_eq!(keys.issued_owner("sigv4", &public_id), None);
    }

    #[test]
    fn a_minted_key_states_its_token_expiry() {
        let keys = signed();
        let (key, _) = keys.mint(Mint::default()).expect("mints");
        assert!(key.expires_at.is_some_and(|at| at > now_s() + 86_400));
    }
}

#[cfg(test)]
mod replay_and_adoption_tests {
    use super::*;

    #[test]
    fn a_replay_claim_is_won_once_per_verifier() {
        let keys = Keys::default();
        assert_eq!(keys.claim_replay("aws", b"k/1", 60), Some(true));
        assert_eq!(keys.claim_replay("aws", b"k/1", 60), Some(false));
        assert_eq!(keys.claim_replay("okta", b"k/1", 60), Some(true));
        let before = now_s();
        assert_eq!(
            keys.claim_replay("aws", b"k/2", 0),
            Some(true),
            "a ttl of 0 is claimed"
        );
        let digest = busbar_crypto::sha256_parts(&[b"aws".as_slice(), b"\0", b"k/2"]);
        let shard = locked(&keys.replays.shards[ReplayTable::shard_of("aws")]);
        let until = shard.entries.get(&digest).map(|(_, until)| *until);
        assert!(until > Some(before), "a ttl of 0 holds one second");
    }

    #[test]
    fn a_1_5_5_binding_naming_no_provider_is_adopted_by_the_exchange() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let exp = now_s() + 600;
        let (key, _) = keys
            .issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), exp)
            .expect("issues");
        keys.change(&key.id, |key| {
            key.idp = Some((String::new(), "alice".into()))
        })
        .expect("changes");
        let (adopted, _) = keys
            .issue_self(("google", "alice"), Vec::new(), "user:alice".into(), exp)
            .expect("an unnamed binding is adopted");
        assert_eq!(adopted.id, key.id);
        assert_eq!(adopted.idp, Some(("google".into(), "alice".into())));
        assert!(matches!(
            keys.issue_self(("okta", "alice"), Vec::new(), "user:alice".into(), exp),
            Err(SelfMint::Held(..))
        ));
    }

    #[test]
    fn key_state_roundtrips_keys_delegate_revocations_and_issued_credentials() {
        let now = now_s();
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let shape = busbar_plugin_sdk::host_side::codec::auth::IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                .into(),
        };
        let (key, _, (pub_id, sec)) = keys
            .mint_issuing(Mint::default(), "sigv4", &shape)
            .expect("mints");
        let revoked = vec![("dt_abc".to_owned(), now + 600)];
        let sealer = crate::atrest::Sealer::of_material(&[7; 32]).expect("sealer");
        let raw = encode_state(
            &locked(&keys.rows),
            &revoked,
            &locked(&keys.issued),
            Some(&sealer),
        )
        .expect("encodes");
        let raw_text = std::str::from_utf8(&raw).expect("utf8");
        assert!(
            raw_text.contains("v1:aead:"),
            "issued secret must be sealed"
        );
        assert!(!raw_text.contains(&hex_lower(sec.as_bytes())));
        let (dec_keys, dec_rev, dec_iss) =
            decode_state(&raw, std::slice::from_ref(&sealer), true).expect("decodes");
        assert_eq!(dec_keys.len(), 1);
        assert_eq!(dec_keys[0].id, key.id);
        assert_eq!(dec_rev, revoked);
        assert_eq!(dec_iss.len(), 1);
        assert_eq!(dec_iss[0].public_id, pub_id);
        assert_eq!(dec_iss[0].secret.as_slice(), sec.as_bytes());
        assert!(decode_state(b"{not-json", &[], false).is_err());
        assert!(
            decode_state(
                br#"{"keys":[],"revoked":[],"issued":[["k1","sigv4","AKIA","deadbeef"]]}"#,
                std::slice::from_ref(&sealer),
                true,
            )
            .is_err(),
            "fenced store refuses plaintext hex issued credential"
        );
    }

    #[test]
    fn decode_state_fails_closed_on_malformed_security_fields() {
        let base = r#"{"id":"k1","generation":"g1","revoked":false,"enabled":true}"#;
        assert!(decode_state(
            format!(r#"{{"keys":[{base}],"revoked":[],"issued":[]}}"#).as_bytes(),
            &[],
            false,
        )
        .is_ok());
        for bad in [
            format!(r#"{{"keys":[{base}]}}"#),
            format!(r#"{{"keys":[{base}],"revoked":null,"issued":[]}}"#),
            format!(r#"{{"keys":[{base}],"revoked":[],"issued":null}}"#),
            format!(r#"{{"keys":[{base}],"revoked":[]}}"#),
            format!(r#"{{"keys":[{base}],"issued":[]}}"#),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":"true","enabled":true}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":null,"enabled":true}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","enabled":true}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":"yes"}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":true,"admin_verbs":"get_info"}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":true,"admin_verbs":["get_info",123]}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":true,"grants":[["allowed_pools"]]}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":true,"labels":{"a":1}}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","generation":"g1","revoked":false,"enabled":true,"idp":["only-one"]}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[{"id":"k1","revoked":false,"enabled":true}],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[123],"revoked":[],"issued":[]}"#.into(),
            r#"{"keys":[],"revoked":"bad","issued":[]}"#.into(),
            r#"{"keys":[],"revoked":[["dt_1"]],"issued":[]}"#.into(),
            r#"{"keys":[],"revoked":[["dt_1","not-a-num"]],"issued":[]}"#.into(),
            r#"{"keys":[],"revoked":[],"issued":"bad"}"#.into(),
            r#"{"keys":[],"revoked":[],"issued":[["k1","sigv4","AKIA","zz"]]}"#.into(),
            r#"{"keys":[],"revoked":[],"issued":[["k1","sigv4","AKIA"]]}"#.into(),
        ] {
            assert!(
                decode_state(bad.as_bytes(), &[], false).is_err(),
                "expected fail-closed error for {bad}"
            );
        }
    }

    #[test]
    fn dirty_noop_mutation_publishes_recovered_state_before_clearing_dirty() {
        let (store, _held) = crate::journal::fixture::store("r5-01-dirty-noop");
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[9; 32]).ok());
        keys.attach_store(Arc::clone(&store)).expect("attach");
        let (key, token) = keys.mint(Mint::default()).expect("mint");
        assert!(keys.verify(&token).is_some());
        // Durable table revoked the key while the live index still holds it with dirty=true.
        let mut revoked_rows = locked(&keys.rows).clone();
        revoked_rows[0].revoked = true;
        let raw = encode_state(&revoked_rows, &[], &[], None).expect("encode");
        crate::store::host_put_sync(&store, "busbar.keys", "keys.v1", b"table", &raw).expect("put");
        keys.mark_dirty();
        // Queued no-op PATCH for an unknown key returns Ok(None), clears dirty, and MUST publish the revoked key.
        assert_eq!(keys.change("missing-key", |_| {}).expect("noop"), None);
        assert!(!keys.is_dirty());
        assert!(
            keys.verify(&token).is_none(),
            "revoked key must not verify after dirty no-op mutation"
        );
        assert!(keys.get(&key.id).expect("key").revoked);
    }

    #[test]
    fn tickets_require_exact_prefix_validate_target_before_consume_and_clamp_ttl() {
        let keys = Keys::default();
        let before = now_s();
        let (tok, exp) = keys
            .issue_ticket(TicketSpec {
                subject: "alice".into(),
                provider: None,
                grants: crate::grants::Grants::default(),
                group: None,
                key: Some("k_1".into()),
                plane: "llm".into(),
                resource: "path:/v1/chat".into(),
                record: b"rec".to_vec(),
                once: true,
                ttl_s: 9999,
            })
            .expect("mint ticket");
        assert!(exp <= before.saturating_add(605), "ttl must clamp to 600s");
        assert!(
            keys.take_ticket_for(&format!("garbage_{tok}"), |_| true)
                .is_none(),
            "substring prefix garbage must be rejected"
        );
        assert!(
            keys.take_ticket_for(&tok, |t| t.plane == "other").is_none(),
            "wrong plane must not redeem"
        );
        let redeemed = keys
            .take_ticket_for(&format!("ek_{tok}"), |t| {
                t.plane == "llm" && t.resource == "path:/v1/chat"
            })
            .expect("ek_-prefixed ticket must redeem when authorized");
        assert_eq!(redeemed.subject, "alice");
        assert!(
            keys.take_ticket_for(&tok, |_| true).is_none(),
            "second redemption of once ticket must fail"
        );
        // Key mutations (rotate, revoke, disable, delete) must purge active tickets for that key.
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[9; 32]).ok());
        let issue = |key_id: &str| {
            keys.issue_ticket(TicketSpec {
                subject: "alice".into(),
                provider: None,
                grants: crate::grants::Grants::default(),
                group: None,
                key: Some(key_id.to_owned()),
                plane: "llm".into(),
                resource: "path:/v1/chat".into(),
                record: b"rec".to_vec(),
                once: false,
                ttl_s: 300,
            })
            .expect("mint ticket")
            .0
        };
        let (k_rot, _) = keys.mint(Mint::default()).expect("key rotate");
        let t_rot = issue(&k_rot.id);
        keys.rotate(&k_rot.id).expect("rotate").expect("known key");
        assert!(keys.take_ticket_for(&t_rot, |_| true).is_none());
        let (k_rev, _) = keys.mint(Mint::default()).expect("key revoke");
        let t_rev = issue(&k_rev.id);
        keys.revoke(&k_rev.id).expect("revoke").expect("known key");
        assert!(keys.take_ticket_for(&t_rev, |_| true).is_none());
        let (k_dis, _) = keys.mint(Mint::default()).expect("key disable");
        let t_dis = issue(&k_dis.id);
        keys.change(&k_dis.id, |k| k.enabled = false)
            .expect("disable")
            .expect("known key");
        assert!(keys.take_ticket_for(&t_dis, |_| true).is_none());
        let (k_del, _) = keys.mint(Mint::default()).expect("key delete");
        let t_del = issue(&k_del.id);
        keys.delete_with(&k_del.id, None)
            .expect("delete")
            .expect("known key");
        assert!(keys.take_ticket_for(&t_del, |_| true).is_none());
    }

    #[test]
    fn claim_replay_isolates_scopes_and_reserves_admin_quota() {
        let keys = Keys::default();
        for i in 0..32_768u32 {
            assert_eq!(
                keys.claim_replay("tenant-a", &i.to_be_bytes(), 60),
                Some(true)
            );
        }
        assert_eq!(
            keys.claim_replay("tenant-a", b"overflow", 60),
            None,
            "single non-admin scope must hit per-scope cap"
        );
        assert_eq!(
            keys.claim_replay("admin:op", b"admin-req-1", 60),
            Some(true),
            "admin scope must never be starved by tenant flood"
        );
        assert_eq!(
            keys.claim_replay("tenant-b", b"req-1", 60),
            Some(true),
            "independent tenant scope must not be blocked by tenant-a cap"
        );
        assert_eq!(
            keys.claim_replay("tenant-b", b"req-1", 60),
            Some(false),
            "duplicate claim in same scope must be rejected as replay"
        );
        keys.flush_caches();
        assert_eq!(
            keys.claim_replay("tenant-b", b"req-1", 60),
            Some(false),
            "flush_caches must preserve replay protection"
        );
    }

    #[test]
    fn tickets_evict_oldest_per_key_without_starving_other_keys() {
        let keys = Keys::default();
        let spec = |key: &str| TicketSpec {
            subject: "u".into(),
            provider: None,
            grants: crate::grants::Grants::default(),
            group: None,
            key: Some(key.into()),
            plane: "streams".into(),
            resource: "session".into(),
            record: Vec::new(),
            once: true,
            ttl_s: 60,
        };
        let (other_tok, _) = keys.issue_ticket(spec("k_other")).expect("other key");
        for _ in 0..300 {
            assert!(
                keys.issue_ticket(spec("k_burst")).is_some(),
                "bursting one key must rotate its own ring, never lock out"
            );
        }
        assert!(
            keys.take_ticket_for(&other_tok, |_| true).is_some(),
            "other key's ticket must survive k_burst rotation"
        );
    }

    #[test]
    fn ticket_eviction_is_fifo_and_flush_caches_preserves_replay() {
        let keys = Keys::default();
        let make = |ttl_s: u64, sub: &str| TicketSpec {
            subject: sub.into(),
            provider: None,
            grants: crate::grants::Grants::default(),
            group: None,
            key: None,
            plane: "streams".into(),
            resource: "r".into(),
            record: Vec::new(),
            once: true,
            ttl_s,
        };
        let (first_long, _) = keys.issue_ticket(make(600, "alice")).expect("first");
        let mut last_short = String::new();
        for i in 0..256 {
            let (tok, _) = keys
                .issue_ticket(make(if i == 255 { 10 } else { 300 }, "alice"))
                .expect("issued");
            if i == 255 {
                last_short = tok;
            }
        }
        assert!(
            keys.take_ticket_for(&first_long, |_| true).is_none(),
            "oldest-issued ticket must be evicted FIFO"
        );
        assert!(
            keys.take_ticket_for(&last_short, |_| true).is_some(),
            "newest short-lived ticket must NOT be evicted ahead of older long-lived tickets"
        );
        assert_eq!(keys.claim_replay("oidc", b"jti-1", 60), Some(true));
        keys.flush_caches();
        assert_eq!(
            keys.claim_replay("oidc", b"jti-1", 60),
            Some(false),
            "flush_caches must never clear replay protection"
        );
    }

    #[test]
    fn claim_replay_async_releases_store_lock_and_fails_closed_on_store_error() {
        let (store, held) = crate::journal::fixture::store("authn-replay-async");
        let keys = Arc::new(Keys::default());
        keys.attach_store(Arc::clone(&store)).expect("attach");
        let (arrived, go) = crate::audit::lock(&held).hold();
        let k2 = Arc::clone(&keys);
        let t = std::thread::spawn(move || {
            crate::journal::fixture::run(k2.claim_replay_async("oidc", b"jti-async-1", 60))
        });
        arrived.recv().expect("commit reached store");
        assert!(
            keys.store.try_lock().is_ok(),
            "claim_replay_async must not hold Keys.store mutex across store I/O"
        );
        go.send(()).expect("release commit");
        assert_eq!(t.join().expect("join"), Some(true));
        assert_eq!(
            crate::journal::fixture::run(keys.claim_replay_async("oidc", b"jti-async-1", 60)),
            Some(false),
            "replay must be rejected after claim"
        );
        // Store read failure on conflict fallback must fail closed (None) and release the local claim so retry succeeds.
        let exp_digest = busbar_crypto::sha256_parts(&[b"oidc".as_slice(), b"\0", b"jti-fail-1"]);
        assert_eq!(
            crate::journal::fixture::run(crate::store::host_claim_replay(
                &store,
                exp_digest,
                1,
                1,
                Vec::new(),
            )),
            Ok(true)
        );
        crate::audit::lock(&held).reads.push_back(true);
        assert_eq!(
            crate::journal::fixture::run(keys.claim_replay_async("oidc", b"jti-fail-1", 60)),
            None
        );
        assert_eq!(
            crate::journal::fixture::run(keys.claim_replay_async("oidc", b"jti-fail-1", 60)),
            Some(true),
            "failed store claim must release local replay entry"
        );
    }

    #[test]
    fn key_rotation_tracks_count_and_timestamp_and_revoke_delete_clear_enabled() {
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        let (k1, _) = keys
            .mint(Mint {
                name: "r".into(),
                ..Mint::default()
            })
            .expect("mint 1");
        assert_eq!(
            (k1.rotation_count, k1.rotated_at, k1.enabled),
            (0, None, true)
        );
        let (rot1, _) = keys.rotate(&k1.id).expect("rotate 1").expect("key 1");
        assert_eq!(rot1.rotation_count, 1);
        assert!(rot1.rotated_at.is_some());
        let (rot2, _) = keys.rotate(&k1.id).expect("rotate 2").expect("key 1");
        assert_eq!(rot2.rotation_count, 2);
        assert!(rot2.rotated_at >= rot1.rotated_at);

        // Revoke and delete both clear `enabled` and survive actual state encode/decode round-trip.
        let revoked = keys.revoke(&k1.id).expect("revoke").expect("revoked key");
        assert!(revoked.revoked && !revoked.enabled);
        let (k2, _) = keys
            .mint(Mint {
                name: "d".into(),
                ..Mint::default()
            })
            .expect("mint 2");
        keys.delete_with(&k2.id, None).expect("delete");
        let got2 = keys.get(&k2.id).expect("tombstoned key");
        assert!(got2.deleted_at.is_some() && !got2.enabled);
        let encoded = encode_state(&keys.list(), &[], &[], None).expect("encode state");
        let (rt_keys, _, _) = decode_state(&encoded, &[], false).expect("decode state");
        let rt1 = rt_keys
            .iter()
            .find(|k| k.id == k1.id)
            .expect("k1 round-trip");
        assert!(rt1.revoked && !rt1.enabled && rt1.rotation_count == 2 && rt1.rotated_at.is_some());
        let rt2 = rt_keys
            .iter()
            .find(|k| k.id == k2.id)
            .expect("k2 round-trip");
        assert!(rt2.deleted_at.is_some() && !rt2.enabled);

        // Legacy persisted row with revoked:true, enabled:true normalizes to enabled:false on decode.
        let legacy = br#"{"keys":[{"id":"k_old","generation":"g1","revoked":true,"enabled":true,"rotation_count":3,"rotated_at":1234}],"revoked":[],"issued":[]}"#;
        let (decoded_keys, _, _) = decode_state(legacy, &[], false).expect("decode legacy");
        assert!(!decoded_keys[0].enabled);
        assert_eq!(
            (decoded_keys[0].rotation_count, decoded_keys[0].rotated_at),
            (3, Some(1234))
        );
    }

    #[test]
    fn bbk_cache_enforces_expiry_revocation_rotation_resign_and_override_signer() {
        let signer_a = crate::tokens::Signer::of_secret(&[11; 32]).expect("signer a");
        let signer_b = crate::tokens::Signer::of_secret(&[22; 32]).expect("signer b");
        let keys = Keys::signed_by(Some(
            crate::tokens::Signer::of_secret(&[11; 32]).expect("signer a"),
        ));
        let (k1, tok1) = keys
            .mint(Mint {
                name: "cached".into(),
                ..Mint::default()
            })
            .expect("mint");
        // 1. First verify populates cache, second verify hits cache cleanly.
        assert_eq!(keys.verify(&tok1).map(|(id, _)| id), Some(k1.id.clone()));
        assert_eq!(keys.verify(&tok1).map(|(id, _)| id), Some(k1.id.clone()));
        // 2. override_signer MUST bypass the cache (wrong signer fails even when cached).
        assert!(keys.verified_with(&tok1, Some(&Some(signer_b))).is_none());
        assert!(keys.verified_with(&tok1, Some(&None)).is_none());
        // 3. Rotation invalidates cached token immediately via live generation check.
        let (_, tok1_rot) = keys.rotate(&k1.id).expect("rotate").expect("rotated");
        assert!(keys.verify(&tok1).is_none());
        assert_eq!(
            keys.verify(&tok1_rot).map(|(id, _)| id),
            Some(k1.id.clone())
        );
        // 4. Revocation invalidates cached token immediately via live key check.
        keys.revoke(&k1.id).expect("revoke");
        assert!(keys.verify(&tok1_rot).is_none());
        // 5. Expired token is never accepted from cache.
        let (k2, _) = keys
            .mint(Mint {
                name: "exp".into(),
                ..Mint::default()
            })
            .expect("mint k2");
        let expired_tok = signer_a.mint(&k2.id, 1, &k2.generation);
        assert!(keys.verify(&expired_tok).is_none());
        // 6. resign() bumps signer_epoch and invalidates previously cached tokens.
        let (k3, tok3) = keys
            .mint(Mint {
                name: "resign".into(),
                ..Mint::default()
            })
            .expect("mint k3");
        assert_eq!(keys.verify(&tok3).map(|(id, _)| id), Some(k3.id.clone()));
        keys.resign(Some(
            crate::tokens::Signer::of_secret(&[33; 32]).expect("signer c"),
        ));
        assert!(keys.verify(&tok3).is_none());
        // 7. Delete invalidates cached token immediately.
        let (k4, tok4) = keys
            .mint(Mint {
                name: "del".into(),
                ..Mint::default()
            })
            .expect("mint k4");
        assert_eq!(keys.verify(&tok4).map(|(id, _)| id), Some(k4.id.clone()));
        keys.delete_with(&k4.id, None).expect("delete");
        assert!(keys.verify(&tok4).is_none());
    }

    #[test]
    fn attaching_a_store_again_adds_no_row_twice() {
        let (store, _held) = crate::journal::fixture::store("authn-attach-twice");
        let keys = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        keys.attach_store(Arc::clone(&store)).expect("attach");
        let shape = busbar_plugin_sdk::host_side::codec::auth::IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGH".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGH".into(),
        };
        keys.mint_issuing(Mint::default(), "sigv4", &shape)
            .expect("mints");
        keys.attach_store(Arc::clone(&store)).expect("attach again");
        assert_eq!(locked(&keys.rows).len(), 1);
        assert_eq!(locked(&keys.issued).len(), 1);
        let fresh = Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok());
        fresh.attach_store(store).expect("attach fresh");
        assert_eq!(locked(&fresh.rows).len(), 1);
        assert_eq!(locked(&fresh.issued).len(), 1);
    }
}

#[cfg(test)]
mod fix1_tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer as _};

    /// A verifier of core-issued credentials: the credential id is the request's path, its replay claim one key.
    mod fx {
        use busbar_plugin_sdk::auth::{self, AuthReq, IssuedShapeRec, ReplayRec};
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::records::{tag as g, Full, Nested, Out, Writer as _};
        use busbar_plugin_sdk::Auth;

        pub(super) const KIND: &str = "fix1-key";

        fn shape_texts(w: &mut Nested<'_>) -> Result<(), Full> {
            for text in ["AKIA", "ABCDEFGH", "ABCDEFGH"] {
                w.put_text(g::TEXT, text)?;
            }
            Ok(())
        }

        pub(super) struct IssuedAuth;

        impl Open for IssuedAuth {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Self)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Ok(())
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(auth::M_VERIFY);
                d.schema(r#"{"type":"object"}"#);
                d.item_text(auth::tag::D_ISSUED_KIND, KIND);
                let shape = IssuedShapeRec {
                    id_len: 20,
                    secret_len: 40,
                };
                d.item_pod_nested(auth::tag::D_ISSUED_SHAPE, &shape, shape_texts);
            }
        }

        impl Auth for IssuedAuth {
            fn verify(&self, _h: &Host, req: &AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
                out.put_text(g::ID_SUBJECT, req.path.get().trim_start_matches('/'))?;
                out.put_pod_tail(auth::tag::REPLAY, &ReplayRec { ttl_s: 60 }, b"jti")?;
                Ok(())
            }
        }

        busbar_plugin_sdk::plugin!(Auth, IssuedAuth, name: "engine-fixture-fix1-issued");
    }

    fn signed() -> Keys {
        Keys::signed_by(crate::tokens::Signer::of_secret(&[7; 32]).ok())
    }

    #[test]
    fn fix1_one_subjects_replay_claims_do_not_lock_out_its_provider() {
        let linked = busbar_host::Linked {
            alias: "engine-fixture-fix1-issued",
            plugin: &fx::PLUGIN,
        };
        let image = busbar_host::admit(linked, 0).expect("admit the fixture");
        let member = Member::Provider {
            name: "idp".to_owned(),
            module: "engine-fixture-fix1-issued".to_owned(),
            settings: Some("{}".to_owned().into()),
        };
        let granted = [("idp".to_owned(), vec![fx::KIND.to_owned()])];
        let (chain, _) = Chain::open_granting(&[image], &[member], &granted, None, None, &|_| 0)
            .expect("open chain");
        let shape = busbar_plugin_sdk::host_side::codec::auth::IssuedShape {
            id_prefix: "AKIA".into(),
            id_len: 20,
            id_alphabet: "ABCDEFGH".into(),
            secret_len: 40,
            secret_alphabet: "ABCDEFGH".into(),
        };
        let keys = signed();
        let (key, _, (public_id, _)) = keys
            .mint_issuing(Mint::default(), fx::KIND, &shape)
            .expect("mints");
        for i in 0..32_768u32 {
            let won = keys.claim_replay("idp", &i.to_be_bytes(), 60);
            assert_eq!(won, Some(true));
        }
        let mut head = Reply::new();
        head.put_text(g::H_PATH, &format!("/{public_id}"))
            .expect("fits");
        let judge = || chain.authenticate(Records::new(head.as_bytes()), &keys);
        let judged = judge();
        assert!(
            matches!(&judged, Outcome::Verified(Principal::Key { id, .. }) if *id == key.id),
            "{judged:?}"
        );
        assert_eq!(
            judge(),
            Outcome::Unverified { presented: true },
            "a replay is still refused"
        );
    }

    #[test]
    fn fix1_a_table_still_dirty_after_its_resyncs_is_an_error() {
        let (store, held) = crate::journal::fixture::store("fix1-authn-dirty");
        let keys = Arc::new(signed());
        keys.attach_store(store).expect("attach");
        // Every store read dirties the table again, so no resync can settle it.
        let dirtied = Arc::clone(&keys);
        locked(&held).on_read = Some(Box::new(move || dirtied.mark_dirty()));
        keys.mark_dirty();
        let blocking = keys.resync_if_dirty();
        let awaited = crate::journal::fixture::run(keys.resync_if_dirty_async());
        locked(&held).on_read = None;
        assert!(blocking.is_err(), "Ok over a dirty table");
        assert!(awaited.is_err(), "async: Ok over a dirty table");
        assert_eq!(keys.resync_if_dirty(), Ok(()));
    }

    #[test]
    fn fix1_a_rotated_token_expires_with_its_key() {
        let keys = signed();
        let at = now_s() + 600;
        let mint = Mint {
            exp: Some(at),
            ..Mint::default()
        };
        let (key, _) = keys.mint(mint).expect("mints");
        let (_, token) = keys.rotate(&key.id).expect("rotates").expect("a key");
        let (_, _, held) = keys.verified(&token).expect("verifies");
        assert_eq!(held.exp, at);
    }

    #[test]
    fn fix1_no_verifier_is_handed_a_core_token() {
        let mut head = Reply::new();
        head.put_pair(g::PAIR, "authorization", b"Bearer opaque")
            .expect("fits");
        for name in KEY_FIELDS {
            head.put_pair(g::PAIR, name, b"bbk_a.b").expect("fits");
        }
        let read = parse_head(Records::new(head.as_bytes()), true);
        assert!(read.presented);
        assert_eq!(read.core_key, None, "the bearer is the credential");
        let names: Vec<_> = read.headers.iter().map(|p| p.name.get()).collect();
        assert_eq!(names, ["authorization"]);
    }
}

#[cfg(test)]
#[path = "authn_tests.rs"]
mod authn_tests;
