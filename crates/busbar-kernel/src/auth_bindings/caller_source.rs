// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CALLER-KEY (the caller-credential design): every member has ONE upstream credential SOURCE, a value fixed
//! when configuration is applied ([`UpstreamCredentialSource`]). `upstream_credentials: passthrough` is the
//! config spelling of [`UpstreamCredentialSource::Caller`]. Everything here runs at config assembly (boot,
//! `--validate`, every admin apply: all resolve through `config::resolve_advised`), except [`AdmittedHead`]:
//! a Caller-source walk's wiped carrier line and the reading point ([`AdmittedHead::presented`], the grammar
//! [`presented`] states over a whole head) the ONE resolution point (`native::NativeBinding::credential`) calls
//! for a Caller source only. Nothing on the request path asks "is this passthrough": a seat with no Caller-source
//! member executes nothing of this (rule 9).
//!
//! Core holds no header names here: the carriers are the ones a plane declares for its protocol word
//! (D_PROTOCOL_CALLER_CARRIER), and the consumed ones are the ones the data chain's auth images declare
//! (D_CARRIER, and the `keys` member's configured carriers).

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::config::UpstreamCreds;
use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};

use crate::diagnostics::{
    CONFIG_AUTH_INSTANCE_NAME_SHARED, CONFIG_CALLER_CARRIER_CONSUMED,
    CONFIG_CALLER_CARRIER_UNDECLARED, CONFIG_CALLER_FALLBACK_CROSSES_SOURCE,
    CONFIG_CALLER_GRANT_UNKNOWN, CONFIG_CALLER_SET_MIXED, PLANE_DECLARES_RESERVED_CREDENTIAL_WORD,
};
use crate::plane_driver::provider_catalog::{CatalogPlan, ProviderCatalogs, ProviderPlane};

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

/// A member's upstream credential source, fixed at assembly (CALLER-KEY "the one concept").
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

impl UpstreamCredentialSource {
    /// Whose credential a member of this source presents: the breaker table's owner column (CALLER-KEY rule 6,
    /// RC4). The caller's for a Caller source (its own key) and for a Connection source (its own stored grant);
    /// the operator's for an Operator source.
    #[must_use]
    pub fn owner(&self) -> busbar_kernel_breaker::classify::CredentialOwner {
        match self {
            Self::Operator => busbar_kernel_breaker::classify::CredentialOwner::Operator,
            Self::Caller(_) | Self::Connection => {
                busbar_kernel_breaker::classify::CredentialOwner::Caller
            }
        }
    }
}

/// Why no carrier could be chosen for a Caller source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierRefusal {
    /// The protocol declares no caller carrier core's carrier parser reads.
    Undeclared,
    /// Every declared carrier is one the route's data chain consumes (the declared fields, in order).
    Consumed(Vec<Box<str>>),
}

/// Whether core's carrier parser (`auth::carried_named`, the gate's) reads `carrier` as declared: THE ONE rule
/// ([`busbar_ports::plane::caller_carrier_readable`], designer 2A-sec-B TC3), the one the plugin loader refuses a
/// describe by, so a loaded plane's carriers all pass it.
fn readable(carrier: &DeclaredCarrier) -> bool {
    busbar_ports::plane::caller_carrier_readable(carrier)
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
    tally_caller_work();
    crate::auth::carried_named([carrier.field()], head).filter(|value| !value.is_empty())
}

/// The head field a cookie travels in: a chain position reading a cookie consumes it whole (B4).
const COOKIE_FIELD: &str = "cookie";

/// B4 (designer 2A-sec 15:48): the head fields a data-chain position's declared carriers consume, in order: a
/// header carrier its field; a cookie carrier the head field `cookie` (the gate's cookie rides that field beside
/// every other cookie of the head, so lending the field lends the gate's cookie); a query carrier none (it is no
/// head field). What the gate as a whole consumes is [`crate::auth::native_data::gate_consumed`] over these.
#[must_use]
pub fn consumed_fields(carriers: &[DeclaredCarrier]) -> Vec<&str> {
    carriers
        .iter()
        .filter_map(|c| match c.place {
            CarrierPlace::Header => Some(&*c.field),
            CarrierPlace::Cookie => Some(COOKIE_FIELD),
            CarrierPlace::Query => None,
        })
        .collect()
}

/// THE ONE closed list of head fields no plane may declare as a caller carrier (B4, designer 2A-sec-B TC2/AC1): a
/// field that frames or routes the upstream request (lending it is request smuggling by declaration), a hop-by-hop
/// field, the forwarding field, and the session cookie field. Every `proxy-*` and `x-forwarded-*` field, the issuer
/// owner's proof field and every credential field an auth image or the build states ([`WithheldFromCallers`]) are
/// refused beside these ([`withheld_from_callers`]). Core names no plugin's credential field here.
const NEVER_A_CALLER_CARRIER: [&str; 10] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "trailer",
    "keep-alive",
    "forwarded",
    COOKIE_FIELD,
];

/// The name prefixes of the proxy and forwarding fields no plane may declare as a caller carrier.
const NEVER_A_CALLER_CARRIER_PREFIX: [&str; 2] = ["proxy-", "x-forwarded-"];

/// XADMIN-TOKEN (2A-sec ruling 25 Nov 07:05): the credential fields an auth image or the build states, withheld from
/// callers beside [`NEVER_A_CALLER_CARRIER`]: every admitted auth image's D_CARRIER head fields (which core strips
/// upstream) and the header the build states the operator credential was retired from
/// (`[package.metadata.busbar.operator-auth] retired_header`, read once by the root). Decided once at config apply,
/// where the root reads every image's describe (`min3_provider_plan::descriptors`, every door), in this one form,
/// lowercase, once each; nothing reads it on the request path.
///
/// `authorization` (and the other fields of `plane_driver::port::CLIENT_CREDENTIAL_FIELDS`) is core's own field, not
/// an image's: a provider key travels in it too, so whether a seat may lend it to a caller is judged per seat against
/// what that seat's gate consumes (B5, [`choose_carrier`], BUSBAR-3414), never refused for every plane here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithheldFromCallers(BTreeSet<Box<str>>);

impl WithheldFromCallers {
    /// The union of `auth_images`' stated carriers (each admitted auth image's D_CARRIER items) and the header
    /// `build` states the operator credential was retired from.
    ///
    /// # Errors
    /// Fail closed, the build does not start: it states no retired operator header, or a stated field is not a
    /// lowercase header field name.
    pub fn stated<'a>(
        auth_images: impl IntoIterator<Item = &'a [DeclaredCarrier]>,
        build: Option<&'a str>,
    ) -> Result<Self, String> {
        let Some(retired) = build else {
            return Err(
                "this build states no `[package.metadata.busbar.operator-auth] retired_header`: the \
                 credential fields withheld from callers are the ones an auth image or the build states, \
                 never decided without the build's"
                    .to_owned(),
            );
        };
        let mut fields = BTreeSet::new();
        for field in auth_images
            .into_iter()
            .flat_map(consumed_fields)
            .chain([retired])
        {
            if crate::plane_driver::port::CLIENT_CREDENTIAL_FIELDS
                .iter()
                .any(|own| own.eq_ignore_ascii_case(field))
            {
                continue;
            }
            if http::HeaderName::from_bytes(field.as_bytes())
                .ok()
                .is_none_or(|name| name.as_str() != field)
            {
                return Err(format!(
                    "the stated credential field `{field}` is not a lowercase header field name"
                ));
            }
            fields.insert(Box::from(field));
        }
        Ok(Self(fields))
    }
}

/// B4, TC2: whether `field` is one no plane may declare as a caller carrier: one of [`NEVER_A_CALLER_CARRIER`], a
/// `proxy-*` or `x-forwarded-*` field, the field the issuer owner carries a proof of possession in, when the build
/// links one, or a credential field an auth image or the build states (`stated`). Provider key fields
/// (`authorization`, a provider's own key header) stay declarable unless an image or the build states them.
#[must_use]
pub fn withheld_from_callers(field: &str, stated: &WithheldFromCallers) -> bool {
    NEVER_A_CALLER_CARRIER
        .iter()
        .any(|never| never.eq_ignore_ascii_case(field))
        || NEVER_A_CALLER_CARRIER_PREFIX.iter().any(|prefix| {
            field
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
        || crate::issuer::seam::proof_field().is_some_and(|proof| proof.eq_ignore_ascii_case(field))
        || stated
            .0
            .iter()
            .any(|known| known.eq_ignore_ascii_case(field))
}

/// B4, at load: the refusal of plane `instance`'s describe when one of its caller carriers
/// (D_PROTOCOL_CALLER_CARRIER) names a field core withholds from callers ([`withheld_from_callers`], over the
/// `stated` fields decided at this apply): a fault of the image, read where the root reads every plane's describe
/// (`min3_provider_plan::descriptors`, every door), never a choice left to assembly. Field and protocol words only.
#[must_use]
pub fn describe_refusal(
    instance: &str,
    carriers: &[busbar_ports::plane::ProtocolCallerCarrier],
    stated: &WithheldFromCallers,
) -> Option<String> {
    let reserved = carriers
        .iter()
        .find(|one| withheld_from_callers(&one.carrier.field, stated))?;
    Some(String::from(PLANE_DECLARES_RESERVED_CREDENTIAL_WORD.coded(format_args!(
        "plane `{instance}` declares `{}` as a field a caller may present its own upstream key on for protocol \
         `{}`, but core withholds that field from every plane: it carries a credential to Busbar or to a proxy, \
         never a provider's key",
        reserved.carrier.field, reserved.protocol
    ))))
}

/// B6 (designer 2A-sec 15:48), at load: the refusal of a plane image that declares [`CALLER_CREDENTIAL_KIND`]
/// among its scope kinds (a route's walk kind or a checked kind). The kind is core's, granted by
/// `allow_caller_credential` only: a plane holding it would make its own `allowed_<root term>: ["*"]` reach every
/// Caller-source set, authorization widened by plugin-written state.
#[must_use]
pub fn reserved_kind_refusal(image: &str, kinds: &[&str]) -> Option<String> {
    kinds.contains(&CALLER_CREDENTIAL_KIND).then(|| {
        String::from(PLANE_DECLARES_RESERVED_CREDENTIAL_WORD.coded(format_args!(
            "plane image `{image}` declares the scope kind `{CALLER_CREDENTIAL_KIND}`, which core keeps for \
             `allow_caller_credential`: a plane's own grant never reaches a passthrough member set"
        )))
    })
}

/// B2 (designer 2A-sec 15:40): the provider bindings of a load ([`super::bind_providers`]) with its Caller-source
/// members' own keyless instances ([`bind_caller`]), refusing any two instances, authored or implicit, that carry
/// one name: which instance a member is bound to never depends on which of two same-named instances was opened
/// last (a provider named `alpha-alpha-caller` yields `alpha-alpha-caller-outbound`, the keyless instance of
/// provider `alpha`'s Caller members). With no Caller member this is `bind_providers` (rule 9).
///
/// # Errors
/// Every refusal text.
pub fn bind_with_callers(
    plan: &super::ProviderPlan<'_>,
    caller: &dyn Fn(&super::MemberView<'_>) -> bool,
) -> Result<super::ProviderBindings, Vec<String>> {
    let mut bindings = super::bind_providers(plan)?;
    let callers = bind_caller(plan, caller)?;
    bindings.implicit.extend(callers.implicit);
    bindings.by_caller = callers.by_attempt;
    let mut named: BTreeSet<&str> = plan.operator.iter().map(|op| op.name).collect();
    let mut refused: Vec<String> = Vec::new();
    for implicit in &bindings.implicit {
        if !named.insert(&implicit.name) {
            let text = String::from(CONFIG_AUTH_INSTANCE_NAME_SHARED.coded(format_args!(
                "`auth.{}` would name two outbound auth instances (core names a provider's instances after the \
                 provider and its protocol): which instance a member is bound to never depends on a name race. \
                 Rename the provider whose name runs into another provider's name and protocol",
                implicit.name
            )));
            if !refused.contains(&text) {
                refused.push(text);
            }
        }
    }
    if refused.is_empty() {
        Ok(bindings)
    } else {
        Err(refused)
    }
}

/// P6 (designer 2A-sec 15:40): THE mapping of a member's configured `upstream_credentials` to its ONE source,
/// every member alike (a provider catalog member, a plane registration): `own` is [`UpstreamCredentialSource::Operator`],
/// `connection` is [`UpstreamCredentialSource::Connection`], `passthrough` is [`UpstreamCredentialSource::Caller`]
/// on the carrier assembly fixed. `None`: `passthrough` with no carrier fixed, which assembly refused (a
/// registration is never given one), so no such member is ever served.
#[must_use]
pub fn source_of(
    mode: UpstreamCreds,
    carrier: Option<&CallerCarrier>,
) -> Option<UpstreamCredentialSource> {
    match mode {
        UpstreamCreds::Own => Some(UpstreamCredentialSource::Operator),
        UpstreamCreds::Connection => Some(UpstreamCredentialSource::Connection),
        UpstreamCreds::Passthrough => carrier.cloned().map(UpstreamCredentialSource::Caller),
    }
}

/// AC2 (designer 2A-sec-B 16:20): THE one predicate of whether an assembled catalog member is a Caller source: its
/// ONE source ([`source_of`]) is [`UpstreamCredentialSource::Caller`]. Every later reader (B1's fallback judgement,
/// the grant kind of a walk) asks this, never the mode or the carrier alone.
#[must_use]
pub fn is_caller_member(target: &crate::plane_driver::provider_catalog::ResolvedMember) -> bool {
    matches!(
        source_of(target.credential_mode, target.caller_carrier.as_ref()),
        Some(UpstreamCredentialSource::Caller(_))
    )
}

// Rule 9's work counter (test builds only): how many times this thread ran the request-path work of a caller
// credential, a capture of the admitted head's carrier lines ([`AdmittedHead::new`]) or a reading of a carrier
// ([`presented`]). A seat with no Caller-source member, and a non-Caller attempt, add nothing to it.
#[cfg(test)]
thread_local! {
    static CALLER_WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The work counter's reading on this thread ([`CALLER_WORK`]).
#[cfg(test)]
pub(crate) fn caller_work() -> u64 {
    CALLER_WORK.with(std::cell::Cell::get)
}

#[inline]
fn tally_caller_work() {
    #[cfg(test)]
    CALLER_WORK.with(|work| work.set(work.get() + 1));
}

/// What a Caller-source walk holds of the admitted head (rule 5; designer 2A-sec P1): for each carrier its route
/// reads (fixed at assembly, `plane_driver::CallerRoutes`), the one line the gate's grammar reads (the first line
/// of the field that is a header line, as `http::HeaderMap::get` gives it), copied ONCE out of the head into wiped
/// secret bytes. Captured only for a walk whose member set is Caller-source (a walk of any other set holds none:
/// rule 9), never lent to the plane (every declared caller carrier is withheld from the plane's head), read in
/// place at the one resolution point ([`Self::presented`]: no second copy), shared by the walk's attempts (one
/// holder, never a copy) and wiped when the unit's walk drops it. It also holds the unit's one-time audit latch
/// (rule 8: a fact of the unit, held on it). Its `Debug` prints presence only.
#[derive(Clone)]
pub struct AdmittedHead(std::sync::Arc<AdmittedInner>);

/// The unit a Caller-source walk's head belongs to, for its one audit row (rule 8; designer 2A-sec Q1, Q3): the
/// unit, its verified principal (anonymous when none) and the configured name of the member set the walk serves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallerUnit {
    pub unit: u64,
    pub principal: Box<str>,
    pub set: Box<str>,
}

/// The held carrier lines (lowercase field, the line's value as wiped secret bytes), the unit they belong to, and
/// the unit's one-time audit latch.
struct AdmittedInner {
    lines: Vec<(Box<str>, busbar_contract::secure::SecureVec)>,
    unit: CallerUnit,
    audited: std::sync::atomic::AtomicBool,
}

impl AdmittedHead {
    /// The lines of `fields` (lowercase) that `each` hands over (each head field, name and value, in the head's
    /// order): the first header line of each field, its value copied once into wiped bytes; any later line of
    /// the field is not kept (the grammar reads the first). `unit`: the unit the walk serves, for its one audit row.
    #[must_use]
    pub fn capture(
        fields: &[Box<str>],
        unit: CallerUnit,
        each: impl FnOnce(&mut dyn FnMut(&str, &[u8])),
    ) -> Self {
        tally_caller_work();
        let mut lines: Vec<(Box<str>, busbar_contract::secure::SecureVec)> =
            Vec::with_capacity(fields.len());
        each(&mut |name: &str, value: &[u8]| {
            let Some(field) = fields.iter().find(|field| field.eq_ignore_ascii_case(name)) else {
                return;
            };
            // A value that is not a header line is passed over, as the header map the gate reads leaves it out: the
            // one predicate (`auth::header_line`, RC6).
            if crate::auth::header_line(value) && !lines.iter().any(|(kept, _)| **kept == **field) {
                lines.push((
                    field.clone(),
                    busbar_contract::secure::SecureVec::from(value),
                ));
            }
        });
        Self(std::sync::Arc::new(AdmittedInner {
            lines,
            unit,
            audited: std::sync::atomic::AtomicBool::new(false),
        }))
    }

    /// A test's admitted head of unit `unit`: every field of `head`, captured as a walk captures its carriers.
    #[cfg(test)]
    #[must_use]
    pub fn for_unit(head: http::HeaderMap, unit: CallerUnit) -> Self {
        let fields: Vec<Box<str>> = head.keys().map(|name| name.as_str().into()).collect();
        Self::capture(&fields, unit, |keep| {
            for (name, value) in &head {
                keep(name.as_str(), value.as_bytes());
            }
        })
    }

    /// A test's admitted head of no particular unit ([`Self::for_unit`]).
    #[cfg(test)]
    #[must_use]
    pub fn new(head: http::HeaderMap) -> Self {
        Self::for_unit(head, CallerUnit::default())
    }

    /// Rule 8, audit half (designer 2A-sec Q1): the unit's ONE audit row, written by the resolution point's Caller
    /// arm with the value it already holds (no second read, no second source test), once per unit
    /// ([`Self::first_audit`]), under the unit's principal and naming its member set.
    pub fn audit(&self, value: &[u8]) {
        if self.first_audit() {
            let unit = &self.0.unit;
            audit_unit(unit.unit, &unit.set, value, &unit.principal);
        }
    }

    /// Whether this is the first time the unit asks to be audited (sets the latch; no lock).
    #[must_use]
    pub fn first_audit(&self) -> bool {
        !self
            .0
            .audited
            .swap(true, std::sync::atomic::Ordering::AcqRel)
    }

    /// Rule 5, THE READING POINT: the value of `carrier` in the held line, read in place by the gate's grammar
    /// ([`crate::auth::carried_field`]: one grammar, so a doubled space or a case variant has the one reading the
    /// gate gives it). `None` (absent, empty, or no such line held): the attempt has no credential (rule 7);
    /// an empty credential is never sent.
    #[must_use]
    pub fn presented(&self, carrier: &CallerCarrier) -> Option<&[u8]> {
        tally_caller_work();
        let (_, line) = self
            .0
            .lines
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(carrier.field()))?;
        crate::auth::carried_field(carrier.field(), line.as_slice())
            .filter(|value| !value.is_empty())
            .map(str::as_bytes)
    }
}

impl std::fmt::Debug for AdmittedHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdmittedHead(<withheld>)")
    }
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
        fallback_refusals(plan, &mut refused);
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

/// A member set's credential source as B1 compares it: for a set holding a Caller-source member, the provider and
/// the carrier (fixed by [`assemble`]; `None` when it refused one) of its first one; `None` for a set with none.
type SetSource<'p> = Option<(&'p str, Option<&'p CallerCarrier>)>;

fn set_source<'p>(plan: &'p CatalogPlan, walk: &str) -> SetSource<'p> {
    plan.targets
        .iter()
        .find(|(key, target)| key.0 == walk && is_caller_member(target))
        .map(|(_, target)| (target.provider.as_str(), target.caller_carrier.as_ref()))
}

/// The operator's name of walk `walk` (its configured member set or member name).
fn set_name<'p>(plan: &'p CatalogPlan, walk: &'p str) -> &'p str {
    plan.member_sets.get(walk).map_or(walk, |set| {
        crate::plane_driver::request_admission::catalog_name(&set.kind)
    })
}

/// B1 (designer 2A-sec 15:40): rule 4 holds across `on_exhausted`. Rule 4 judges one member set at a time; a
/// fallback spills the walk into another set, so every set's fallback is followed transitively (each set once:
/// a cycle is the member-set grammar's refusal, BUSBAR-3109; a missing target of a passthrough set is refused here too, AC4) and each set reached must have
/// the source the walk started with: a Caller-source set falls back only to Caller-source sets of the SAME provider
/// read on the SAME carrier (a caller's key is never sent to another provider, a caller without a key or whose
/// members fail is never served on the operator's key), and a set of any other source never falls back into a
/// Caller-source set. The first crossing of each set's chain is refused (BUSBAR-3184), naming both sets. Part of
/// [`assemble`], so judged at boot, `--validate` and every admin apply alike.
fn fallback_refusals(plan: &CatalogPlan, refused: &mut Vec<String>) {
    for (walk, set) in &plan.member_sets {
        let from = set_source(plan, walk);
        let mut visited: BTreeSet<&str> = BTreeSet::from([walk.as_str()]);
        let mut at = set;
        while let Some(crate::config::OnExhaustedCfg::FallbackMemberSet(next)) =
            &at.config.on_exhausted
        {
            // AC4: a passthrough set's fallback that resolves to no set is refused here, never a silent stop.
            let Some((next_walk, next_set)) = plan
                .select(next)
                .and_then(|walk| plan.member_sets.get(walk).map(|set| (walk, set)))
            else {
                if from.is_some() {
                    refused.push(String::from(CONFIG_CALLER_FALLBACK_CROSSES_SOURCE.coded(format_args!(
                        "member set `{instance}.{from_name}` is `upstream_credentials: passthrough` and falls back \
                         (`on_exhausted`) to `{next}`, which is no member set of `{instance}`: a caller's key never \
                         follows a fallback that cannot be judged",
                        instance = plan.instance,
                        from_name = set_name(plan, walk),
                    ))));
                }
                break;
            };
            if !visited.insert(next_walk) {
                break;
            }
            let to = set_source(plan, next_walk);
            if from != to && (from.is_some() || to.is_some()) {
                let why = match (from, to) {
                    (Some(_), None) => "which is not `upstream_credentials: passthrough`: a caller is never \
                                        served on another credential than its own"
                        .to_owned(),
                    (Some((provider, _)), Some((other, _))) if provider != other => format!(
                        "a passthrough set of provider `{other}`: a caller's key for `{provider}` is never sent \
                         to another provider"
                    ),
                    (Some(_), Some(_)) => "a passthrough set that reads the caller's key from another carrier"
                        .to_owned(),
                    (None, _) => "a passthrough set: a walk on another credential source never spills into a \
                                  set that sends the caller's key"
                        .to_owned(),
                };
                refused.push(String::from(CONFIG_CALLER_FALLBACK_CROSSES_SOURCE.coded(format_args!(
                    "member set `{instance}.{from_name}` falls back (`on_exhausted`) to member set \
                     `{instance}.{to_name}`, {why}. Fall back from a passthrough set only to a passthrough set of \
                     its provider, or not at all",
                    instance = plan.instance,
                    from_name = set_name(plan, walk),
                    to_name = set_name(plan, next_walk),
                ))));
                break;
            }
            at = next_set;
        }
    }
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

/// The audit action of the row a Caller-source unit writes (CALLER-KEY rule 8, audit half).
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
    if let Some(key) = key {
        // A key is held: the fingerprint, or `unavailable` when the MAC could not be made (never a row that reads
        // as the no-key one).
        out.push_str(" fp=");
        match key.fingerprint(value) {
            Some(print) => out.push_str(&print),
            None => out.push_str("unavailable"),
        }
        out.push_str(" keygen=");
        out.push_str(key.generation());
    }
    out
}

/// Boot, after the deployment keyset is bound: one warning when no fingerprint key is held (Caller-source units are
/// then audited as `source=caller` with no fingerprint, never a per-process stand-in). Said once, no code.
pub fn warn_if_no_fingerprint_key() {
    if FINGERPRINT_KEY.get().is_none() {
        tracing::warn!(
            "this node holds no deployment keyset: Caller-source units are audited as source=caller without a fingerprint"
        );
    }
}

/// The most characters of a member set's name a caller-credential audit row carries.
const AUDIT_SET_CHARS: usize = 128;

/// THE ONE AUDIT ROW OF A CALLER-SOURCE UNIT, written where its key is in hand (the resolution point), once per
/// unit (the latch is [`AdmittedHead::first_audit`]): `source=caller`, and the keyed fingerprint with its generation. Only here: never a metric label, a log
/// line, a usage row or an error text. No deployment key: no fingerprint (the boot said so, [`warn_if_no_fingerprint_key`]).
/// The row names the member set the unit served (`set=<configured name>`, at most 128 characters;
/// designer 2A-sec Q3): with B1 (a fallback never crosses a source or a provider) one row per unit says whose key
/// was used where. Its principal is the unit's verified one (anonymous when none).
pub fn audit_unit(unit: u64, set: &str, value: &[u8], principal: &str) {
    let key = FINGERPRINT_KEY.get();
    let mut resource = audit_resource(unit, key, value);
    resource.push_str(" set=");
    resource.extend(set.chars().take(AUDIT_SET_CHARS));
    #[cfg(test)]
    CALLER_AUDIT_ROWS.with(|rows| {
        rows.borrow_mut()
            .push((resource.clone(), principal.to_owned()));
    });
    crate::audit::auditlog::emit_unit_row_now(
        CALLER_CREDENTIAL_USED,
        &resource,
        crate::audit_ring::OUTCOME_APPLIED,
        principal,
    );
}

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "caller_source_tests.rs"]
mod caller_source_tests;

#[cfg(test)]
#[cfg(not(busbar_loom_models))]
#[path = "caller_source_audit_tests.rs"]
mod caller_source_audit_tests;

// The caller-credential audit rows this thread wrote (test builds only): (resource, principal), in order.
#[cfg(test)]
thread_local! {
    static CALLER_AUDIT_ROWS: std::cell::RefCell<Vec<(String, String)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Take the caller-credential audit rows this thread wrote ([`CALLER_AUDIT_ROWS`]).
#[cfg(test)]
pub(crate) fn take_caller_audit_rows() -> Vec<(String, String)> {
    CALLER_AUDIT_ROWS.with(|rows| std::mem::take(&mut *rows.borrow_mut()))
}
