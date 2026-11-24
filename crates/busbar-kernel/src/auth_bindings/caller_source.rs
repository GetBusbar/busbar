// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BYOK-MODEL (pm/designs/BYOK-MODEL.md): every member has ONE upstream credential SOURCE, a value fixed
//! when configuration is applied ([`UpstreamCredentialSource`]). `upstream_credentials: passthrough` is the
//! config spelling of [`UpstreamCredentialSource::Caller`]. Everything here runs at config assembly (boot,
//! `--validate`, every admin apply: all resolve through `config::resolve_advised`), except [`presented`],
//! the reading point the ONE resolution point (`native::NativeBinding::credential`) calls for a Caller
//! source only. Nothing on the request path asks "is this passthrough": a seat with no Caller-source
//! member executes nothing of this (rule 9).
//!
//! Core holds no header names here: the carriers are the ones a plane declares for its protocol word
//! (D_PROTOCOL_CALLER_CARRIER), and the consumed ones are the ones the data chain's auth images declare
//! (D_CARRIER, and the `keys` member's configured carriers).

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::config::UpstreamCreds;
use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};

use crate::diagnostics::{
    CONFIG_CALLER_CARRIER_CONSUMED, CONFIG_CALLER_CARRIER_UNDECLARED, CONFIG_CALLER_GRANT_UNKNOWN,
    CONFIG_CALLER_SET_MIXED,
};
use crate::plane_driver::provider_catalog::{ProviderCatalogs, ProviderPlane};

/// The scope kind a role binding's `allow_caller_credential` grants a Caller-source member set under
/// (rule 3): its own kind, so no `allowed_<root term>` list reaches a Caller-source set by itself.
pub const CALLER_CREDENTIAL_KIND: &str = "caller_credential";

/// The most caller carriers a plane states for one protocol word (D_PROTOCOL_CALLER_CARRIER).
pub const CALLER_CARRIERS_PER_PROTOCOL: usize =
    busbar_plugin_abi::plane::CALLER_CARRIERS_PER_PROTOCOL;

/// The one carrier a Caller-source member reads the caller's upstream credential from, fixed at
/// assembly ([`choose_carrier`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerCarrier(DeclaredCarrier);

impl CallerCarrier {
    /// The head field (lowercase).
    #[must_use]
    pub fn field(&self) -> &str {
        &self.0.field
    }
    /// The carrier as the plane declared it.
    #[must_use]
    pub fn declared(&self) -> &DeclaredCarrier {
        &self.0
    }
}

/// A member's upstream credential source, fixed at assembly (BYOK-MODEL "the one concept").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamCredentialSource {
    /// The configured credential of the binding's own outbound auth instance (today's `own`): the
    /// instance is the binding's port.
    Operator,
    /// A credential the caller presents on this one carrier (BYOK, `passthrough`): the binding's
    /// instance holds none.
    Caller(CallerCarrier),
    /// The verified caller's stored grant (`connection`).
    Connection,
}

/// Why no carrier could be chosen for a Caller source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierRefusal {
    /// The protocol declares no caller carrier core's carrier parser reads.
    Undeclared,
    /// Every declared carrier is one the route's data chain consumes (the declared fields, in order).
    Consumed(Vec<Box<str>>),
}

/// Whether core's carrier parser (`auth::carried_named`, the gate's) reads `carrier` as declared: a
/// head field; on `authorization` the `Bearer` token, so that field must state that scheme; on any
/// other field the whole value, so it states none. Any other declaration is not one core can read.
fn readable(carrier: &DeclaredCarrier) -> bool {
    let bearer_field = *carrier.field == *http::header::AUTHORIZATION.as_str();
    carrier.place == CarrierPlace::Header
        && !carrier.proof
        && match carrier.scheme.as_deref() {
            Some(scheme) => {
                bearer_field && scheme.eq_ignore_ascii_case(crate::auth::AUTH_SCHEME_BEARER)
            }
            None => !bearer_field,
        }
}

/// Rules 1 and 2: the ONE carrier of a Caller-source member, the first `declared` one (preference
/// order) that no position of the route's data chain reads (`consumed`, field names in any case).
///
/// # Errors
/// [`CarrierRefusal::Undeclared`] when the protocol declares none core reads;
/// [`CarrierRefusal::Consumed`] when the chain consumes every one.
pub fn choose_carrier(
    declared: &[DeclaredCarrier],
    consumed: &[&str],
) -> Result<CallerCarrier, CarrierRefusal> {
    let readable: Vec<&DeclaredCarrier> = declared.iter().filter(|c| readable(c)).collect();
    if readable.is_empty() {
        return Err(CarrierRefusal::Undeclared);
    }
    let taken = |c: &DeclaredCarrier| consumed.iter().any(|f| f.eq_ignore_ascii_case(&c.field));
    readable
        .iter()
        .find(|c| !taken(c))
        .map(|c| CallerCarrier((*c).clone()))
        .ok_or_else(|| CarrierRefusal::Consumed(readable.iter().map(|c| c.field.clone()).collect()))
}

/// Why a member set holding a Caller-source member is refused (rule 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetRefusal {
    /// Its Caller members name two providers (the first two, in order).
    TwoProviders(Box<str>, Box<str>),
    /// It mixes Caller members with members of another source.
    Mixed,
}

/// Rule 4: a member set (`(provider, mode)` per member) whose members are Caller sources must be all
/// Caller sources, of one provider: a caller's key is never sent to a second provider and never
/// replaced by the lane's key on failover. A set with no Caller member is not judged.
#[must_use]
pub fn member_set_refusal(members: &[(&str, UpstreamCreds)]) -> Option<SetRefusal> {
    let caller = |mode: &UpstreamCreds| *mode == UpstreamCreds::Passthrough;
    let (first, _) = members.iter().find(|(_, mode)| caller(mode))?;
    if members.iter().any(|(_, mode)| !caller(mode)) {
        return Some(SetRefusal::Mixed);
    }
    members
        .iter()
        .find(|(provider, _)| provider != first)
        .map(|(other, _)| SetRefusal::TwoProviders((*first).into(), (*other).into()))
}

/// Rule 5, THE READING POINT: the value of the chosen carrier in the admitted head, read by the auth
/// kind's carrier parser ([`crate::auth::carried_named`], the gate's: one grammar, so a doubled space, a
/// case variant or a duplicate line has the one reading the gate gives it). `None` (absent or empty):
/// the attempt has no credential (rule 7); an empty credential is never sent.
#[must_use]
pub fn presented<'h>(carrier: &CallerCarrier, head: &'h http::HeaderMap) -> Option<&'h str> {
    crate::auth::carried_named([carrier.field()], head).filter(|value| !value.is_empty())
}

/// The lines of the admitted head a Caller-source member may read (rule 5): every line of each carrier
/// assembly fixed for the seat's Caller-source members ([`caller_fields`]), as the head holds them, in order,
/// duplicates kept, so the one grammar ([`presented`]) gives them the gate's one reading. Captured once per
/// request, only on a seat with a Caller-source member (rule 9: a seat with none captures nothing), never
/// lent to the plane (every declared caller carrier is withheld from the plane's head), and read only at
/// the one resolution point. Shared by the request's attempts; dropped with the unit. Its `Debug` prints
/// presence only.
#[derive(Clone)]
pub struct AdmittedHead(std::sync::Arc<http::HeaderMap>);

impl AdmittedHead {
    /// The captured lines, held as `head` holds them.
    #[must_use]
    pub fn new(head: http::HeaderMap) -> Self {
        Self(std::sync::Arc::new(head))
    }

    /// The captured lines, for the one resolution point.
    #[must_use]
    pub fn head(&self) -> &http::HeaderMap {
        &self.0
    }
}

impl std::fmt::Debug for AdmittedHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmittedHead(<withheld>)")
    }
}

/// The carriers a seat's Caller-source members read (each fixed at assembly, once each, lowercase): what a
/// request on that seat captures of its admitted head ([`AdmittedHead`]). `None` for a seat with no
/// Caller-source member: such a seat captures nothing (rule 9).
#[must_use]
pub fn caller_fields<'s>(
    sources: impl IntoIterator<Item = &'s UpstreamCredentialSource>,
) -> Option<std::sync::Arc<[Box<str>]>> {
    let mut fields: Vec<Box<str>> = Vec::new();
    for source in sources {
        if let UpstreamCredentialSource::Caller(carrier) = source {
            if !fields
                .iter()
                .any(|f| f.eq_ignore_ascii_case(carrier.field()))
            {
                fields.push(carrier.field().to_ascii_lowercase().into());
            }
        }
    }
    (!fields.is_empty()).then(|| fields.into())
}

/// The fingerprint of a caller's upstream key for the unit audit row (rule 8, audit half; never a money row, a
/// metric, a log line or an error text): `"c_"` + 32 hex characters, HMAC-SHA256 under the deployment-derived
/// key truncated to 128 bits ([`FingerprintKey`]); never the value, never a prefix of it. `None` while this node
/// holds no deployment keyset: the row then carries no fingerprint, never the value or a per-process stand-in.
#[must_use]
pub fn fingerprint(value: &[u8]) -> Option<Box<str>> {
    FINGERPRINT_KEY.get()?.fingerprint(value)
}

/// The HKDF `info` the caller-key fingerprint key is derived under from the deployment keyset (the label is
/// fixed and versioned: a change of label is a new `v`, never an edit).
pub const FINGERPRINT_KEY_INFO: &[u8] = b"busbar.records.caller-key.v1";

/// The fingerprint's prefix (a caller key's, apart from `records.user`'s `u_`).
const FINGERPRINT_PREFIX: &str = "c_";

/// How many MAC bytes a fingerprint carries (128 bits).
const FINGERPRINT_BYTES: usize = 16;

/// The fingerprint key, once the deployment keyset is bound. Held as a secret, read under the kernel seal.
static FINGERPRINT_KEY: std::sync::OnceLock<FingerprintKey> = std::sync::OnceLock::new();

/// Keep the fingerprint key, derived from the deployment keyset when it is bound (boot). The first call
/// wins: a running process never changes it.
pub fn bind_fingerprint_key(key: FingerprintKey) {
    let _ = FINGERPRINT_KEY.set(key);
}

/// What the data chain of the configuration being assembled reads: the header fields its positions
/// consume (their D_CARRIER and the `keys` member's carriers), and the positions core could not
/// judge (an auth image whose carriers it does not hold), which consume everything (fail closed).
#[derive(Clone, Debug, Default)]
pub struct ChainCarriers {
    pub consumed: Vec<Box<str>>,
    pub unjudged: Vec<Box<str>>,
}

/// Rules 1-4 at assembly, over every provider catalog: fixes each Caller-source member's one carrier
/// ([`crate::plane_driver::provider_catalog::ResolvedMember::caller_carrier`]) and answers every
/// refusal (coded, published), in catalog order. `grants` = every name a role binding's
/// `allow_caller_credential` lists. A configuration with no Caller-source member is untouched and
/// answers nothing (rule 9).
pub fn assemble(
    catalogs: &mut ProviderCatalogs,
    planes: &[ProviderPlane],
    chain: &ChainCarriers,
    grants: &[&str],
) -> Vec<String> {
    let mut refused = Vec::new();
    let consumed: Vec<&str> = chain.consumed.iter().map(|f| &**f).collect();
    let mut caller_sets: BTreeSet<String> = BTreeSet::new();
    for plan in catalogs.values_mut() {
        let plane = planes.iter().find(|p| p.instance == plan.instance);
        let mut sets: BTreeMap<String, Vec<(String, UpstreamCreds)>> = BTreeMap::new();
        for ((walk, member), target) in &mut plan.targets {
            sets.entry(walk.clone())
                .or_default()
                .push((target.provider.clone(), target.credential_mode));
            target.caller_carrier = None;
            if target.credential_mode != UpstreamCreds::Passthrough {
                continue;
            }
            let at = format!("{}.{member}", plan.instance);
            if !chain.unjudged.is_empty() {
                refused.push(
                    CONFIG_CALLER_CARRIER_CONSUMED
                        .coded(format_args!(
                            "`{at}` is `upstream_credentials: passthrough`, but core holds no carriers for \
                             the data chain position(s) {}, so it cannot prove the caller's upstream key \
                             is not a credential the chain consumes",
                            names(&chain.unjudged)
                        ))
                        .into(),
                );
                continue;
            }
            let declared: Vec<DeclaredCarrier> = plane
                .into_iter()
                .flat_map(|p| &p.caller_carriers)
                .filter(|c| *c.protocol == *target.protocol)
                .map(|c| c.carrier.clone())
                .collect();
            match choose_carrier(&declared, &consumed) {
                Ok(carrier) => target.caller_carrier = Some(carrier),
                Err(CarrierRefusal::Undeclared) => refused.push(
                    CONFIG_CALLER_CARRIER_UNDECLARED
                        .coded(format_args!(
                            "`{at}` is `upstream_credentials: passthrough`, but its protocol `{}` declares \
                             no carrier a caller may present its own upstream key on; use `own` or \
                             `connection`, or a plane that declares one",
                            target.protocol
                        ))
                        .into(),
                ),
                Err(CarrierRefusal::Consumed(fields)) => refused.push(
                    CONFIG_CALLER_CARRIER_CONSUMED
                        .coded(format_args!(
                            "`{at}` is `upstream_credentials: passthrough`, but every carrier its protocol \
                             `{}` declares for the caller's upstream key ({}) is read by the data chain \
                             ({}): a credential the gate consumed is never sent upstream. Have callers \
                             authenticate on a carrier the protocol does not declare, or use `own`",
                            target.protocol,
                            names(&fields),
                            names(&chain.consumed)
                        ))
                        .into(),
                ),
            }
        }
        for (walk, members) in &sets {
            let pairs: Vec<(&str, UpstreamCreds)> =
                members.iter().map(|(p, m)| (p.as_str(), *m)).collect();
            if !pairs.iter().any(|(_, m)| *m == UpstreamCreds::Passthrough) {
                continue;
            }
            let named = plan.member_sets.get(walk).map_or(walk.as_str(), |set| {
                crate::plane_driver::request_admission::catalog_name(&set.kind)
            });
            caller_sets.insert(named.to_owned());
            match member_set_refusal(&pairs) {
                None => {}
                Some(SetRefusal::Mixed) => refused.push(
                    CONFIG_CALLER_SET_MIXED
                        .coded(format_args!(
                            "member set `{}.{named}` mixes `upstream_credentials: passthrough` members with \
                             members of another credential source: a caller's key is never replaced by the \
                             lane's key on failover. Put the passthrough members in a set of their own",
                            plan.instance
                        ))
                        .into(),
                ),
                Some(SetRefusal::TwoProviders(first, other)) => refused.push(
                    CONFIG_CALLER_SET_MIXED
                        .coded(format_args!(
                            "member set `{}.{named}` has `upstream_credentials: passthrough` members of two \
                             providers (`{first}`, `{other}`): a caller's key is never sent to a second \
                             provider. Give each provider's passthrough members a set of their own",
                            plan.instance
                        ))
                        .into(),
                ),
            }
        }
    }
    for grant in grants {
        if *grant != crate::plane_grants::grant::ALL_ITEMS && !caller_sets.contains(*grant) {
            refused.push(
                CONFIG_CALLER_GRANT_UNKNOWN
                    .coded(format_args!(
                        "`allow_caller_credential` names `{grant}`, which is no member set whose members are \
                         `upstream_credentials: passthrough`; name such a set, or `*`"
                    ))
                    .into(),
            );
        }
    }
    refused
}

/// The carrier assembly fixed for each Caller-source member, one line each (`--validate` prints them,
/// INTERFACE-MOVE row 15 (a)): field names only, never a value.
#[must_use]
pub fn chosen_lines(catalogs: &ProviderCatalogs) -> Vec<String> {
    catalogs
        .values()
        .flat_map(|plan| {
            plan.targets()
                .iter()
                .filter_map(move |((walk, member), target)| {
                    target.caller_carrier.as_ref().map(|carrier| {
                        format!(
                            "`{}.{member}` (member set `{walk}`): `upstream_credentials: passthrough` reads the \
                             caller's own upstream key from `{}`",
                            plan.instance,
                            carrier.field()
                        )
                    })
                })
        })
        .collect()
}

fn names(fields: &[Box<str>]) -> String {
    fields
        .iter()
        .map(|f| format!("`{f}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The Caller-source attempts' own bindings ([`bind_caller`]).
#[derive(Default)]
pub struct CallerBindings {
    /// One keyless instance per distinct `(provider, wire format, style, settings)`, each holding NO
    /// credential ([`super::CredentialFrom::None`]).
    pub implicit: Vec<super::ImplicitInstance>,
    /// `(serving plane instance, provider, wire format)` -> its keyless instance. Never an instance
    /// [`super::bind_providers`] gave the provider's key.
    pub by_attempt: BTreeMap<super::AttemptKey, Box<str>>,
}

fn authored_instance_text(provider: &str) -> String {
    format!(
        "provider `{provider}` names an authored `identity-providers:` instance in `auth:`, and a member \
         reaching it is `upstream_credentials: passthrough`: such a member presents the caller's own \
         credential through the provider's protocol binding or a style word, never through an authored \
         instance (which may hold a credential of its own); drop the provider's `auth:` or use \
         `upstream_credentials: own`"
    )
}

/// Kept from sec-byok (the custody skeleton): the bindings of the Caller-source members `caller`
/// names. Each such attempt gets its OWN implicit instance, `<p>-<d>-caller-outbound`
/// (`<p>-<d>-<v>-caller-outbound` when planes state different bindings for one `(p, d)`), of the style
/// the provider's own binding takes, holding no credential: the caller's credential is read at the one
/// resolution point per call, so a Caller attempt is never bound to an instance holding the provider's
/// key. A provider whose `auth:` names an authored instance is refused for a Caller member. With no
/// Caller member this binds nothing (rule 9).
///
/// # Errors
/// Every refusal text.
pub fn bind_caller(
    plan: &super::ProviderPlan<'_>,
    caller: &dyn Fn(&super::MemberView<'_>) -> bool,
) -> Result<CallerBindings, Vec<String>> {
    use super::{ProviderAuth, Settings};
    let mut refused = Vec::new();
    let mut out = CallerBindings::default();
    let operator = |name: &str| plan.operator.iter().find(|o| o.name == name);
    let mut wanted: BTreeMap<(&str, &str, &str, Settings), BTreeSet<&str>> = BTreeMap::new();
    for m in plan.members.iter().filter(|m| caller(m)) {
        let Some(p) = plan.providers.iter().find(|p| p.name == m.provider) else {
            continue;
        };
        let d = m.wire_format.unwrap_or(p.protocol);
        let (style, settings) = match super::style_word(p.auth, plan.styles, plan.operator) {
            Some(word) => (
                word,
                Settings::Forwarded {
                    token_url: None,
                    scope: None,
                    subject: None,
                },
            ),
            None => match p.auth {
                ProviderAuth::Instance(_) => {
                    let text = authored_instance_text(p.name);
                    if !refused.contains(&text) {
                        refused.push(text);
                    }
                    continue;
                }
                ProviderAuth::None | ProviderAuth::Style(_) => {
                    let Some(stated) = super::stated_of(plan.rows, m.image, d, p.protocol) else {
                        refused.push(super::no_row_text(m.member, p.name, d));
                        continue;
                    };
                    super::stated_binding(stated)
                }
            },
        };
        wanted
            .entry((p.name, d, style, settings))
            .or_default()
            .insert(m.plane);
    }
    let mut per_pd: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (p, d, _, _) in wanted.keys() {
        *per_pd.entry((p, d)).or_default() += 1;
    }
    for ((p, d, style, settings), planes) in wanted {
        let first = planes.iter().next().copied().unwrap_or_default();
        let name: Box<str> = if per_pd.get(&(p, d)).copied() == Some(1) {
            format!("{p}-{d}-caller-outbound").into()
        } else {
            format!("{p}-{d}-{first}-caller-outbound").into()
        };
        if operator(&name).is_some() {
            refused.push(super::squat_text(&name, &format!("providers.{p}")));
            continue;
        }
        let module = match super::outbound_owner(plan.styles, style) {
            Ok(owner) => owner,
            Err(why) => {
                refused.push(why.text(&format!("auth.{name}"), style));
                continue;
            }
        };
        for v in planes {
            out.by_attempt
                .insert((v.into(), p.into(), d.into()), name.clone());
        }
        out.implicit.push(super::ImplicitInstance {
            name,
            module: module.into(),
            style: style.into(),
            credential: super::CredentialFrom::None,
            settings,
            provider_acceptance: None,
        });
    }
    if refused.is_empty() {
        Ok(out)
    } else {
        Err(refused)
    }
}

/// The audit action of the row a Caller-source unit writes (BYOK-MODEL rule 8, audit half).
pub const CALLER_CREDENTIAL_USED: &str = "egress.caller_credential_used";

/// The fingerprint key and the generation of the deployment key it was derived from.
pub struct FingerprintKey {
    key: busbar_contract::redacted::Secret<[u8; 32]>,
    generation: Box<str>,
}

impl FingerprintKey {
    #[must_use]
    pub fn new(key: busbar_contract::redacted::Secret<[u8; 32]>, generation: &str) -> Self {
        Self {
            key,
            generation: generation.into(),
        }
    }

    #[must_use]
    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// `"c_"` + the first 128 bits of HMAC-SHA256(key, value) in hex.
    #[must_use]
    pub fn fingerprint(&self, value: &[u8]) -> Option<Box<str>> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mac =
            busbar_contract::crypto::hmac_sha256(self.key.expose(&crate::seal::lend()), value)
                .ok()?;
        let mut out = String::with_capacity(FINGERPRINT_PREFIX.len() + 2 * FINGERPRINT_BYTES);
        out.push_str(FINGERPRINT_PREFIX);
        for &byte in &mac[..FINGERPRINT_BYTES] {
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        Some(out.into())
    }
}

/// The `resource` of the unit row a Caller-source unit writes: the source by value (the member is a Caller-source
/// one; nothing on the request path asks), and, only while a deployment key is held, the fingerprint of the
/// presented key and the generation of the key it was derived under (fingerprints compare within one generation).
#[must_use]
pub fn audit_resource(unit: u64, key: Option<&FingerprintKey>, value: &[u8]) -> String {
    let mut out = format!("unit:{unit} source=caller");
    if let Some((key, print)) = key.and_then(|k| k.fingerprint(value).map(|p| (k, p))) {
        out.push_str(" fp=");
        out.push_str(&print);
        out.push_str(" keygen=");
        out.push_str(key.generation());
    }
    out
}

/// How many recent units the once-per-unit latch remembers.
const AUDITED_UNITS: usize = 8192;

/// The recent units already audited: a unit's later attempts say nothing again. Bounded; the oldest is forgotten.
static AUDITED: std::sync::Mutex<
    Option<(
        std::collections::HashSet<u64>,
        std::collections::VecDeque<u64>,
    )>,
> = std::sync::Mutex::new(None);

/// Whether this is the first time `unit` asks to be audited.
fn first_for_unit(unit: u64) -> bool {
    let mut held = AUDITED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (seen, order) = held.get_or_insert_with(Default::default);
    if !seen.insert(unit) {
        return false;
    }
    order.push_back(unit);
    if order.len() > AUDITED_UNITS {
        if let Some(old) = order.pop_front() {
            seen.remove(&old);
        }
    }
    true
}

/// THE ONE AUDIT ROW OF A CALLER-SOURCE UNIT, written where its key is in hand (the resolution point), once per
/// unit: `source=caller`, and the keyed fingerprint with its generation. Only here: never a metric label, a log
/// line, a usage row or an error text. No deployment key: no fingerprint, and one warning said once.
pub fn audit_unit(unit: u64, value: &[u8]) {
    if !first_for_unit(unit) {
        return;
    }
    let key = FINGERPRINT_KEY.get();
    if key.is_none() {
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| {
            tracing::warn!(
                "this node holds no deployment keyset: Caller-source units are audited as source=caller without a fingerprint"
            );
        });
    }
    crate::audit::auditlog::emit_unit_row_now(
        CALLER_CREDENTIAL_USED,
        &audit_resource(unit, key, value),
        crate::audit_ring::OUTCOME_APPLIED,
        "system",
    );
}

#[cfg(test)]
#[path = "caller_source_tests.rs"]
mod caller_source_tests;

#[cfg(test)]
#[path = "caller_source_audit_tests.rs"]
mod caller_source_audit_tests;
