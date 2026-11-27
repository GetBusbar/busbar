// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Concrete preparation shared by native consumers. Only this module owns verified state.
//! Root supplies opened ports and frozen policy; no prepared identity is accepted as input.

use super::chain_run::{
    prepare_snapshot as verify_snapshot, run_owned_chain, AuthServices, ChainEnd, ChainInstance,
    IdentityPolicy, Request, Verdict,
};
use super::native_admin::PreparedAnswer;
use super::native_policy::ChainPolicy;
use super::verdicts::VerdictCache;
use crate::directory::HoldSet;
use crate::inbound::request_snapshot::ChargedRequestSnapshot;
use crate::issued::IssuedCredentials;
use crate::plane_driver::port_intents::Namespace;
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use busbar_plugin_abi::host_side::caller::{Caller, InstanceLimits};
use busbar_plugin_abi::types::KindCode;
use busbar_ports::auth::{AuthIn, AuthPort, Responded, Verify, VerifyAnswer};
use busbar_ports::CallCx;
use foldhash::HashMap;
use std::hash::Hasher;
use std::sync::Arc;

/// S8's actual instance and admitted describe, with the same reservation used by DIRECTORY.
pub struct OpenedAuth {
    pub who: Namespace,
    pub port: Arc<dyn AuthPort>,
    pub methods: u64,
    pub out_of_process: bool,
    pub limits: InstanceLimits,
}

/// Actual S7 owners. Issued grants come from operator policy, never plugin describes.
pub struct AuthOwners {
    pub issued: Arc<dyn IssuedCredentials>,
    pub replay: Arc<dyn ReplayGuard>,
    pub cache: Arc<dyn VerdictCache>,
}

pub struct AuthInstance {
    pub opened: OpenedAuth,
    pub keys: Arc<KeyRefresh>,
    pub holds: Box<[Arc<HoldSet>]>,
}

/// Concrete verification result. Arbitrary admin trait implementations cannot create
/// the private identity value carried here or enter DATA completion.
pub enum NativePreparedAnswer {
    Identity(Arc<PreparedNativeIdentity>),
    NotMine,
    Rejected,
    Held,
}

/// A set of header names asked in any case: keyed by the hash of the case-folded name, and each
/// bucket checked case-insensitively, so a collision never admits a name that is not in the set.
#[derive(Default)]
pub(crate) struct HeaderNames {
    buckets: HashMap<u64, Vec<Box<str>>>,
}

/// The hash a header name is keyed under: the same for every case of the name.
fn header_key(name: &str) -> u64 {
    let mut hasher = std::hash::BuildHasher::build_hasher(&foldhash::fast::FixedState::default());
    for byte in name.bytes() {
        hasher.write_u8(byte.to_ascii_lowercase());
    }
    hasher.finish()
}

impl HeaderNames {
    pub(crate) fn of<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut set = Self::default();
        for name in names {
            set.insert(name);
        }
        set
    }

    /// Add `name`; `false` when the set already held it in some case.
    pub(crate) fn insert(&mut self, name: &str) -> bool {
        if self.contains(name) {
            return false;
        }
        self.buckets
            .entry(header_key(name))
            .or_default()
            .push(Box::from(name));
        true
    }

    /// Whether `name`, in any case, is in the set.
    pub(crate) fn contains(&self, name: &str) -> bool {
        self.buckets
            .get(&header_key(name))
            .is_some_and(|bucket| bucket.iter().any(|known| known.eq_ignore_ascii_case(name)))
    }
}

/// What the chain's instances state together, read once when the chain is assembled so a request
/// looks it up and never sweeps the instances.
struct InstanceFacts {
    /// The first instance that declares a `WWW-Authenticate` challenge.
    challenge_at: Option<usize>,
    /// Every instance states the headers its credential arrives in (and there is one).
    all_declare_headers: bool,
    /// The declared credential headers.
    headers: HeaderNames,
    /// The opened instances' names, in chain order.
    names: Box<[Arc<str>]>,
}

impl InstanceFacts {
    fn of(instances: &[Arc<AuthInstance>]) -> Self {
        Self {
            challenge_at: instances
                .iter()
                .position(|instance| instance.opened.port.challenge().is_some()),
            all_declare_headers: !instances.is_empty()
                && instances
                    .iter()
                    .all(|instance| !instance.opened.port.cred_headers().is_empty()),
            headers: HeaderNames::of(instances.iter().flat_map(|instance| {
                instance
                    .opened
                    .port
                    .cred_headers()
                    .iter()
                    .map(|header| &**header)
            })),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "chain assembly at boot or config apply, not per request: the names are collected once per chain, bounded by the configured auth instance count"
                )
            )]
            names: instances
                .iter()
                .map(|instance| Arc::clone(&instance.opened.who.name))
                .collect(),
        }
    }
}

/// A retained chain cannot acquire a newer application's authority while verifying a request.
pub struct NativeChain {
    /// The verifiers, in configured order: the members that identify. A responder is never one.
    instances: Vec<Arc<AuthInstance>>,
    /// What the verifiers state together, read once at assembly.
    facts: InstanceFacts,
    /// A4: the responders (D_RESPONDER images), in configured order. They run before the verifiers on every head
    /// of the chain and answer only a stamp ([`Stamp`]): they never identify and are never verdict-cached.
    responders: Box<[Arc<AuthInstance>]>,
    policy: ChainPolicy,
    owners: Arc<AuthOwners>,
    data: bool,
    /// The chain names the built-in member `anonymous`: a caller that presents no credential is
    /// identified as the principal `anonymous`. What that principal may use, and under which
    /// group it is limited, comes from `role_bindings.anonymous`, exactly as for any identity.
    anonymous: bool,
    /// The chain names the built-in member `keys`: core's own verifier of the tokens core signs
    /// (`auth::native_keys`). Only a data chain can; the operator chain never has it.
    keys: bool,
    /// The request fields `keys` takes a core-issued key from: the `keys` chain entry's `carriers`
    /// setting (operator config, KR-B9), `authorization` alone when it names none. Core keeps no
    /// list of vendor key fields of its own.
    key_carriers: crate::issued::KeyCarriers,
    /// What this chain's gate consumes, by the ONE derivation (`auth::native_data::gate_consumed` over
    /// [`Self::gate_readers`]), stored when the chain is assembled (and again when its `keys` carriers are set): the
    /// gate's reading ([`Self::consumes`]) asks it by name, never a second list (CALLER-KEY B5 as ruled).
    consumed: HeaderNames,
}

/// A4: what a chain's responders said for one request ([`NativeChain::respond`]): the response fields core writes
/// onto this request's answer, in chain order, and the status core answers with instead of routing, if a responder
/// named one. One stamp per request; it holds each responder's answer as decoded (no copy per field).
#[derive(Debug, Default)]
pub struct Stamp {
    answers: smallvec::SmallVec<[Responded; 1]>,
    status: Option<u16>,
}

impl Stamp {
    /// The first `RSP_STATUS` a responder named (200..=299): core answers it, empty body, and routes nothing.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// The stamp's fields, `(lowercase name, value)`, in chain order then in each responder's order.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.answers.iter().flat_map(Responded::fields)
    }

    /// Whether the stamp writes nothing and names no status.
    pub fn is_empty(&self) -> bool {
        self.status.is_none() && self.fields().next().is_none()
    }
}

/// The built-in members a data chain names beside its opened instances.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BuiltIn {
    /// [`ANONYMOUS`].
    pub anonymous: bool,
    /// [`KEYS`].
    pub keys: bool,
}

impl BuiltIn {
    /// The built-in members `names` (a chain as the operator wrote it) names.
    pub fn named<'a>(names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut members = Self::default();
        for name in names {
            members.anonymous |= name == ANONYMOUS;
            members.keys |= name == KEYS;
        }
        members
    }

    /// Whether `name` is a built-in member's word: it names no opened instance.
    pub fn is(name: &str) -> bool {
        name == ANONYMOUS || name == KEYS
    }
}

/// The built-in chain member that verifies the tokens core itself signs: `auth.chain: [keys]`.
pub const KEYS: &str = crate::config::KEYS_MODULE;

/// The built-in chain member that admits a caller presenting no credential, and the principal it
/// identifies that caller as (1.5.5's audit attribution for its open relay). An operator writes
/// `auth: { chain: [anonymous] }` to run an open relay; nothing is one by omission.
pub const ANONYMOUS: &str = "anonymous";

/// The provider a request a core ticket admitted is attributed to (`auth::native_ticket`). It is
/// not a chain member: no operator names it, and it is never the anonymous principal.
pub const TICKET: &str = "ticket";

/// The reserved provider name of a credential core's issuer issued (DESIGN-REFINE R22): its scopes
/// are the roles it asserts under this name, granted exactly as a provider's roles are, through
/// `auth.role_bindings.<issuer>.<scope>`. It is not a chain member and no identity provider may
/// answer to it: only the built-in member `keys` admits such a credential.
pub const ISSUED: &str = "issuer";

/// The load refusal of an explicitly empty chain. An empty list is what a templating slip
/// produces, and everywhere else an empty list means none: here it would mean everyone.
pub const EMPTY_CHAIN_REFUSED: &str = "auth.chain is empty: no verifier, so nobody could be admitted. To run an open relay, name it: \
     `chain: [anonymous]`, and grant it under `role_bindings.anonymous`";

/// BUSBAR-3181 for a chain member that declares the proof field as a credential header. Spelled
/// whole here because a chain refusal is a `&'static str`; the text is the catalog template's
/// (`diagnostics::coded::config_auth_carrier_proof_field`) with this member's place in it.
pub const CARRIER_IS_PROOF_FIELD: &str = "BUSBAR-3181: a data chain member's declared credential \
     headers name the field a proof of possession is carried in; a proof is not a credential, so \
     use a member that reads its credential from another header. See \
     https://getbusbar.com/docs/1.6/errors/BUSBAR-3181";

impl NativeChain {
    /// Assemble the existing operator preparation from actual opened owners and frozen policy.
    pub fn operator(
        instances: Vec<Arc<AuthInstance>>,
        policy: ChainPolicy,
        owners: Arc<AuthOwners>,
    ) -> Self {
        Self {
            facts: InstanceFacts::of(&instances),
            instances,
            policy,
            responders: Box::default(),
            owners,
            data: false,
            anonymous: false,
            // SECURITY: the admin listener's chain never judges a core-minted token.
            keys: false,
            key_carriers: crate::issued::KeyCarriers::default(),
            consumed: HeaderNames::default(),
        }
        .with_consumed()
    }

    /// Whether the chain names the built-in member `keys`: a core-signed token presented on its
    /// route is judged by core's own verifier, and by no instance.
    pub fn admits_keys(&self) -> bool {
        self.keys
    }

    /// Whether the chain names the built-in member `anonymous`: it can yield a subject its callers
    /// share, so a route that keeps state per caller is not mounted under it.
    pub fn admits_anonymous(&self) -> bool {
        self.anonymous
    }

    /// Whether the chain is `anonymous` alone: 1.5.5's open relay. No credential is read and no
    /// verifier runs; every caller is the principal `anonymous`.
    pub fn is_open(&self) -> bool {
        self.anonymous && self.instances.is_empty() && !self.keys
    }

    /// Assemble one explicit DATA chain from the actual opened reservations. This is
    /// preparation ownership, never a final route/resource authorization decision.
    ///
    /// A chain with no instance is refused ([`EMPTY_CHAIN_REFUSED`]): nobody could be admitted.
    pub fn data(
        epoch: u64,
        instances: Vec<Arc<AuthInstance>>,
        owners: Arc<AuthOwners>,
    ) -> Result<Self, &'static str> {
        Self::assemble(epoch, instances, owners, BuiltIn::default())
    }

    /// The DATA chain of an operator who named the built-in member `anonymous` among (or instead
    /// of) its verifiers: `instances` are the other members, in order, and may be none (the open
    /// relay).
    pub fn data_admitting_anonymous(
        epoch: u64,
        instances: Vec<Arc<AuthInstance>>,
        owners: Arc<AuthOwners>,
    ) -> Result<Self, &'static str> {
        Self::assemble(
            epoch,
            instances,
            owners,
            BuiltIn {
                anonymous: true,
                keys: false,
            },
        )
    }

    /// The DATA chain of an operator who named built-in members among (or instead of) its
    /// verifiers: `instances` are the opened members, in order, and may be none where a built-in
    /// member is named. `keys` judges a core-signed token whatever its place in the list (no
    /// instance is ever handed one); `anonymous` is always last.
    pub fn data_with(
        epoch: u64,
        instances: Vec<Arc<AuthInstance>>,
        owners: Arc<AuthOwners>,
        members: BuiltIn,
    ) -> Result<Self, &'static str> {
        Self::assemble(epoch, instances, owners, members)
    }

    fn assemble(
        epoch: u64,
        instances: Vec<Arc<AuthInstance>>,
        owners: Arc<AuthOwners>,
        members: BuiltIn,
    ) -> Result<Self, &'static str> {
        let BuiltIn { anonymous, keys } = members;
        let mut ids = std::collections::BTreeSet::new();
        let mut names = std::collections::BTreeSet::new();
        if instances.is_empty() && !anonymous && !keys {
            return Err(EMPTY_CHAIN_REFUSED);
        }
        for instance in &instances {
            let opened = &instance.opened;
            if opened.who.instance == 0
                || opened.who.name.as_ref() == crate::config::KEYS_MODULE
                // The word is the built-in member's: no instance may answer to it, or its
                // principals would earn the open relay's binding.
                || opened.who.name.as_ref() == ANONYMOUS
                // Nor to the issued credentials' reserved name, or they would earn their scopes.
                || opened.who.name.as_ref() == ISSUED
                || !ids.insert(opened.who.instance)
                || !names.insert(opened.who.name.as_ref())
                || opened.methods
                    & (busbar_plugin_abi::auth::M_VERIFY | busbar_plugin_abi::auth::M_VERIFY_IO)
                    == 0
            {
                return Err("native data chain has an unsupported or duplicate reservation");
            }
        }
        // A4: responders run first, in configured order, and are kept apart from the verifiers so no verifier walk,
        // credential scan or verdict cache ever meets one. A chain of responders alone keeps no verifier: every
        // caller stays unverified (fail closed, never an open relay).
        let (responders, instances): (Vec<_>, Vec<_>) = instances
            .into_iter()
            .partition(|instance| instance.opened.port.responder().is_some());
        // A member that reads a CREDENTIAL from the proof-of-possession field is refused here, when
        // the chain is assembled (boot and apply), never as a refusal of each request. The same
        // field declared as the member's proof carrier (CF_PROOF) is the legal shape.
        if let Some(field) = crate::issuer::seam::proof_field() {
            let reads_proof_as_credential = instances.iter().any(|instance| {
                instance.opened.port.carriers().iter().any(|carrier| {
                    carrier.place == busbar_ports::auth::CarrierPlace::Header
                        && !carrier.proof
                        && carrier.field.eq_ignore_ascii_case(field)
                })
            });
            if reads_proof_as_credential {
                return Err(CARRIER_IS_PROOF_FIELD);
            }
        }
        Ok(Self {
            facts: InstanceFacts::of(&instances),
            instances,
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "chain assembly at boot or config apply, not per request: the responders are boxed once per chain, bounded by the configured auth instance count"
                )
            )]
            responders: responders.into_boxed_slice(),
            policy: ChainPolicy::new(epoch, Vec::new()),
            owners,
            data: true,
            anonymous,
            keys,
            key_carriers: crate::issued::KeyCarriers::default(),
            consumed: HeaderNames::default(),
        }
        .with_consumed())
    }

    /// This data chain's `keys` member reads a core-issued key from `carriers` (the `keys` chain
    /// entry's `carriers` setting, [`crate::config::AuthCfg::key_carriers`]) instead of
    /// `authorization` alone. A chain that does not name `keys` reads no key whatever is given.
    #[must_use]
    pub fn reading_keys_from(mut self, carriers: crate::issued::KeyCarriers) -> Self {
        self.key_carriers = carriers;
        self.with_consumed()
    }

    /// This chain with its consumed set ([`Self::consumes`]) derived from its readers as they now stand.
    fn with_consumed(mut self) -> Self {
        let consumed = crate::auth::native_data::gate_consumed(self.gate_readers());
        self.consumed = HeaderNames::of(consumed.iter().map(|field| &**field));
        self
    }

    /// Whether `name` (any case) is a field the chain's `keys` member reads a key from. Always
    /// false for a chain that does not name `keys`.
    pub fn reads_key_carrier(&self, name: &str) -> bool {
        self.keys && self.key_carriers.reads(name)
    }

    /// The fields the chain's `keys` member reads a key from (none for a chain without `keys`).
    pub fn key_carriers(&self) -> impl Iterator<Item = &str> {
        self.key_carriers.names().filter(|_| self.keys)
    }

    /// The identity of a caller whose core-signed token the built-in member `keys` verified
    /// (`auth::native_keys::admit`): the key's id is the subject. It carries no replay key and
    /// belongs to no instance; its key is re-judged at the gate (`CoreKey::standing`).
    pub(crate) fn core_identity(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
        core: super::native_keys::CoreKey,
    ) -> Arc<PreparedNativeIdentity> {
        Arc::new(PreparedNativeIdentity {
            chain: Arc::clone(self),
            instance: None,
            request,
            identity: busbar_ports::auth::Identity::of_subject(core.subject()),
            cx,
            cutoff: None,
            core: Some(core),
            origin: Origin::Keys,
        })
    }

    /// The identity of a caller whose credential core's issuer answered live for the route
    /// (`auth::native_keys::admit_issued`): the subject the issuer names, attributed to the
    /// reserved provider [`ISSUED`], its scopes the roles it asserts. It belongs to no instance and
    /// carries no replay key; the issuer's standing ends where the grant's does.
    pub(crate) fn issued_identity(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
        issued: crate::issuer::seam::Issued,
    ) -> Arc<PreparedNativeIdentity> {
        Arc::new(PreparedNativeIdentity {
            chain: Arc::clone(self),
            instance: None,
            request,
            identity: busbar_ports::auth::Identity::of_subject(issued.subject()),
            cx,
            cutoff: None,
            core: None,
            origin: Origin::Issued(issued),
        })
    }

    /// The identity of a request a core ticket admitted. Only the ticket verifier's value
    /// (`auth::native_ticket::TicketVerified`) can make one: its key is the issuer's governed key
    /// as it stands now, and it is never the anonymous principal.
    pub fn ticket_identity(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
        verified: &super::native_ticket::TicketVerified,
    ) -> Arc<PreparedNativeIdentity> {
        Arc::new(PreparedNativeIdentity {
            chain: Arc::clone(self),
            instance: None,
            request,
            identity: verified.identity().clone(),
            cx,
            cutoff: None,
            core: None,
            origin: Origin::Ticket {
                key: Arc::clone(verified.key()),
                record: busbar_contract::secure::SecureVec::from(verified.ticket_record()),
                issued_for: verified.issued_for().map(Box::from),
            },
        })
    }

    /// The principal a caller that presents no credential is identified as, where the chain
    /// admits `anonymous`.
    fn anonymous_identity(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
    ) -> NativePreparedAnswer {
        NativePreparedAnswer::Identity(Arc::new(PreparedNativeIdentity {
            chain: Arc::clone(self),
            instance: None,
            request,
            identity: busbar_ports::auth::Identity::of_subject(ANONYMOUS),
            cx,
            cutoff: None,
            core: None,
            origin: Origin::Anonymous,
        }))
    }

    /// Whether the request's head carries a credential this chain would read ([`Self::consumes`]). A request
    /// that carries one and that no member accepts is not anonymous: it is not verified.
    fn presents_credential(&self, request: &ChargedRequestSnapshot) -> bool {
        request
            .with_auth_input(|input| {
                input
                    .headers
                    .iter()
                    .any(|field| self.consumes(field.name.get()))
            })
            // A head that cannot be read is not the head of a caller presenting nothing.
            .unwrap_or(true)
    }

    pub fn is_data(&self) -> bool {
        self.data
    }

    pub fn epoch(&self) -> u64 {
        self.policy.epoch()
    }

    /// Whether this chain is the one `names` (a route's chain as configured) states: the same
    /// opened instances in the same order, and exactly the built-in members it names. A route
    /// that names `keys` is never bound to a chain without the member, nor the reverse.
    pub fn matches_names(&self, names: &[Box<str>]) -> bool {
        let members = BuiltIn::named(names.iter().map(|name| &**name));
        // Responders and verifiers each keep their configured order; a name is the next of one or the other.
        let mut responders = self
            .responders
            .iter()
            .map(|r| &*r.opened.who.name)
            .peekable();
        let mut verifiers = self.facts.names.iter().map(|name| &**name).peekable();
        let opened = names.iter().filter(|name| !BuiltIn::is(name)).all(|name| {
            if responders.peek() == Some(&&**name) {
                responders.next();
                true
            } else if verifiers.peek() == Some(&&**name) {
                verifiers.next();
                true
            } else {
                false
            }
        });
        members.anonymous == self.anonymous
            && members.keys == self.keys
            && opened
            && responders.next().is_none()
            && verifiers.next().is_none()
    }

    /// Existing admin projection over the same concrete preparation loop.
    pub async fn prepare(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
    ) -> Result<PreparedAnswer, busbar_ports::PortError> {
        Ok(match self.prepare_snapshot(cx, request).await? {
            NativePreparedAnswer::Identity(value) => PreparedAnswer::Identity(value),
            NativePreparedAnswer::NotMine => PreparedAnswer::NotMine,
            NativePreparedAnswer::Rejected => PreparedAnswer::Rejected,
            NativePreparedAnswer::Held => PreparedAnswer::Held,
        })
    }

    /// KA-F9/F45 (E02): the `WWW-Authenticate` text the first instance of the chain that states
    /// one declares (`D_CHALLENGE`), with its `{public_url}` and `{mount}` words unwritten. The
    /// challenge of a route's 401 comes from the instances bound to it, not from the plane.
    pub fn challenge(&self) -> Option<&str> {
        self.facts
            .challenge_at
            .and_then(|at| self.instances.get(at))
            .and_then(|instance| instance.opened.port.challenge())
    }

    /// Every header field its instances read a credential from (their header D_CARRIERs), in chain order
    /// (duplicates possible).
    pub fn carriers(&self) -> impl Iterator<Item = &str> {
        self.instances
            .iter()
            .flat_map(|instance| instance.opened.port.cred_headers().iter().map(|h| &**h))
    }

    /// Whether every member of the chain states the header its credential arrives in (a header
    /// D_CARRIER). Only then does a head carrying none of the chain's carriers prove that no
    /// member could verify it: a member that states no header may verify by something a head's
    /// fields do not show (a client certificate, the peer), and nothing is concluded for it.
    pub fn reads_only_declared_headers(&self) -> bool {
        self.facts.all_declare_headers
    }

    /// Whether the gate of this chain consumes head field `name` (any case): the stored answer of the ONE derivation
    /// (`auth::native_data::gate_consumed` over [`Self::gate_readers`]; CALLER-KEY B5 as ruled). `authorization` only
    /// where a reader of the chain reads it: on the open relay a caller's own `Authorization` is no credential the
    /// gate judged, so it neither makes the caller unverified nor is it withheld as the gate's.
    pub(crate) fn consumes(&self, name: &str) -> bool {
        self.consumed.contains(name)
    }

    /// The readers of this chain's gate ([`crate::auth::native_data::GateReader`]): every position (verifier or
    /// responder) by the header carriers it declares, or [`GateReader::Undeclared`] when it declares none (fail
    /// closed); the `keys` member by the fields it reads a key from; the admin seat's gate (an operator chain), which
    /// always reads `authorization`. `anonymous` reads nothing.
    ///
    /// [`GateReader::Undeclared`]: crate::auth::native_data::GateReader::Undeclared
    pub fn gate_readers(&self) -> impl Iterator<Item = crate::auth::native_data::GateReader<'_>> {
        use crate::auth::native_data::GateReader;
        let positions = self
            .instances
            .iter()
            .chain(self.responders.iter())
            .flat_map(|instance| {
                let headers = instance.opened.port.cred_headers();
                headers
                    .iter()
                    .map(|header| GateReader::Reads(header))
                    .chain(headers.is_empty().then_some(GateReader::Undeclared))
            });
        positions
            .chain(self.key_carriers().map(GateReader::Reads))
            .chain((!self.data).then_some(GateReader::Authorization))
    }

    /// Whether the chain reads a credential from header `name`: one its instances declare
    /// (header D_CARRIER), or a field its `keys` member reads a key from (its configured carriers).
    /// Every scan of a head's credentials (presented, audience, sender constraint, core's own
    /// keys) reads exactly these, so a credential is never admitted by moving it to a field one
    /// scan skips.
    pub fn reads_header(&self, name: &str) -> bool {
        self.reads_key_carrier(name) || self.facts.headers.contains(name)
    }

    /// Whether the chain has a responder: only then can a head be answered by [`NativeChain::respond`].
    pub fn has_responders(&self) -> bool {
        !self.responders.is_empty()
    }

    /// A4: run the chain's responders on `request`, in configured order, before any verifier: their fields are
    /// unioned in chain order into one stamp for the request, and the first `RSP_STATUS` ends the walk. A
    /// responder is asked directly, never through the verdict cache. A responder that passes (`NOT_MINE`), refuses,
    /// fails or whose answer core cannot read adds nothing: a stamp only ever loosens what a browser may read of
    /// an answer core would give anyway, so a missing one is the closed outcome.
    pub async fn respond(&self, cx: CallCx, request: &ChargedRequestSnapshot) -> Stamp {
        let mut stamp = Stamp::default();
        for instance in self.responders.iter() {
            let port = instance.opened.port.as_ref();
            let said = match request.with_auth_input(|input| port.verify(cx, input, None)) {
                Ok(Verify::Done(done)) => done,
                Ok(Verify::Io(io)) => io.await,
                Err(_) => break,
            };
            if let Ok(VerifyAnswer::Responded(answer)) = said {
                let status = answer.status();
                stamp.answers.push(answer);
                if status.is_some() {
                    stamp.status = status;
                    break;
                }
            }
        }
        stamp
    }

    pub async fn prepare_snapshot(
        self: &Arc<Self>,
        cx: CallCx,
        request: Arc<ChargedRequestSnapshot>,
    ) -> Result<NativePreparedAnswer, busbar_ports::PortError> {
        // `anonymous` alone: the open relay reads no credential and runs no verifier.
        if self.is_open() {
            return Ok(self.anonymous_identity(cx, request));
        }
        for instance in &self.instances {
            let caller = caller(instance, cx);
            let services = AuthServices {
                issued: self.owners.issued.as_ref(),
                replay: self.owners.replay.as_ref(),
                policy: &self.policy,
            };
            let verdict = verify_snapshot(
                &services,
                self.owners.cache.as_ref(),
                ChainInstance {
                    id: instance.opened.who.instance,
                    port: instance.opened.port.as_ref(),
                    caller: &caller,
                    keys: &instance.keys,
                    holds: &instance.holds,
                },
                cx,
                &request,
            )
            .await?;
            match verdict {
                Verdict::NotMine => continue,
                Verdict::Identity(identity) => {
                    let cutoff = match identity.replay() {
                        Some((_, ttl)) => {
                            let Some(until) = request.now_s().checked_add(ttl.clamp(1, 86_400))
                            else {
                                return Ok(NativePreparedAnswer::Rejected);
                            };
                            Some(until)
                        }
                        None => None,
                    };
                    return Ok(NativePreparedAnswer::Identity(Arc::new(
                        PreparedNativeIdentity {
                            chain: Arc::clone(self),
                            instance: Some(Arc::clone(instance)),
                            request,
                            identity,
                            cx,
                            cutoff,
                            core: None,
                            origin: Origin::Instance,
                        },
                    )));
                }
                Verdict::Held => return Ok(NativePreparedAnswer::Held),
                Verdict::Rejected { .. } | Verdict::PolicyRejected { .. } => {
                    return Ok(NativePreparedAnswer::Rejected);
                }
            }
        }
        // Beside verifiers, `anonymous` is the last member: it admits only a caller every other
        // member passed over AND that presents no credential. A caller a member can verify by
        // something a head's fields do not show (a client certificate) is that member's, never
        // anonymous; a credential no member accepts stays unverified, never downgraded.
        if self.anonymous && !self.presents_credential(&request) {
            return Ok(self.anonymous_identity(cx, request));
        }
        Ok(NativePreparedAnswer::NotMine)
    }

    #[doc(hidden)]
    pub fn verify<'a>(
        &'a self,
        cx: CallCx,
        req: &AuthIn<'_>,
    ) -> impl std::future::Future<Output = ChainEnd> + Send + 'a {
        let request = Request::new(req);
        async move {
            // One caller and one chain position per configured instance, on the stack for an ordinary chain.
            let mut callers: smallvec::SmallVec<[_; 4]> = smallvec::SmallVec::new();
            for instance in &self.instances {
                let opened = &instance.opened;
                callers.push(Caller {
                    plugin: &opened.who.plugin,
                    kind: KindCode::Auth,
                    name: &opened.who.name,
                    instance: opened.who.instance,
                    slot: opened.who.slot,
                    chain: 0,
                    deadline: cx.deadline,
                    stack: cx.stack,
                    out_of_process: opened.out_of_process,
                    mono_ns: cx.mono_ns,
                    limits: opened.limits,
                });
            }
            let mut chain: smallvec::SmallVec<[_; 4]> = smallvec::SmallVec::new();
            for (instance, caller) in self.instances.iter().zip(&callers) {
                chain.push(ChainInstance {
                    id: instance.opened.who.instance,
                    port: instance.opened.port.as_ref(),
                    caller,
                    keys: &instance.keys,
                    holds: &instance.holds,
                });
            }
            let services = AuthServices {
                issued: self.owners.issued.as_ref(),
                replay: self.owners.replay.as_ref(),
                policy: &self.policy,
            };
            run_owned_chain(&services, self.owners.cache.as_ref(), &chain, cx, request).await
        }
    }
}

fn caller(instance: &AuthInstance, cx: CallCx) -> Caller<'_> {
    let opened = &instance.opened;
    Caller {
        plugin: &opened.who.plugin,
        kind: KindCode::Auth,
        name: &opened.who.name,
        instance: opened.who.instance,
        slot: opened.who.slot,
        chain: 0,
        deadline: cx.deadline,
        stack: cx.stack,
        out_of_process: opened.out_of_process,
        mono_ns: cx.mono_ns,
        limits: opened.limits,
    }
}

pub struct PreparedNativeIdentity {
    chain: Arc<NativeChain>,
    /// The instance that verified the credential; `None` for the anonymous principal of an
    /// explicitly empty data chain (nothing was verified).
    instance: Option<Arc<AuthInstance>>,
    request: Arc<ChargedRequestSnapshot>,
    identity: busbar_ports::auth::Identity,
    cx: CallCx,
    cutoff: Option<u64>,
    /// The core-signed token the built-in member `keys` verified; `None` for every other
    /// identity. Its key is the identity's key: no role binding is consulted for it.
    core: Option<super::native_keys::CoreKey>,
    /// How the identity was reached. Stated by its constructor, never inferred from which other
    /// field is empty: "no instance verified it" is not "anonymous" (a ticket or a core-signed
    /// token is verified by core itself).
    origin: Origin,
}

/// How a [`PreparedNativeIdentity`] was reached.
enum Origin {
    /// An instance of the chain verified the credential.
    Instance,
    /// The built-in member `anonymous`: the caller presented no credential.
    Anonymous,
    /// The built-in member `keys` verified a core-signed token.
    Keys,
    /// The built-in member `keys` admitted a credential core's issuer answered live for the route:
    /// the facts the issuer asserts about it.
    Issued(crate::issuer::seam::Issued),
    /// A core ticket admitted the request.
    Ticket {
        /// The issuer's governed key as it stands now.
        key: Arc<busbar_contract::records::VirtualKey>,
        /// The record the plane stored at the mint (empty when it stored none), with nothing of
        /// the issuer binding: what `PlaneReq.ticket_record` is.
        record: busbar_contract::secure::SecureVec,
        /// The resource (`<kind>:<value>`) the credential was issued for, where it was admitted as
        /// a step of a holder route's chain (`TicketVerified::issued_for`): the session binds the
        /// request's walk to its member. `None` for a ticket a ticket route admitted.
        issued_for: Option<Box<str>>,
    },
}

impl std::fmt::Debug for PreparedNativeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedIdentity").finish_non_exhaustive()
    }
}

impl PreparedNativeIdentity {
    pub fn credential_headers(&self) -> &[Box<str>] {
        self.instance
            .as_ref()
            .map_or(&[], |instance| instance.opened.port.cred_headers())
    }
    pub fn request(&self) -> &Arc<ChargedRequestSnapshot> {
        &self.request
    }
    pub fn authorize(&self, now_s: u64) -> Result<(), u32> {
        self.fresh(now_s)?;
        // The anonymous principal was verified by no instance; no instance policy applies to it.
        let Some(instance) = &self.instance else {
            return Ok(());
        };
        self.request
            .with_auth_input(|req| {
                let now = AuthIn { now_s, ..*req };
                self.chain
                    .policy
                    .authorize(instance.opened.who.instance, &self.identity, &now)
            })
            .map_err(|_| busbar_plugin_abi::fail::refused::R_POLICY)?
    }
    pub fn claim(&self) -> busbar_plugin_abi::host_side::caller::BoxFut<'_, bool> {
        Box::pin(async move {
            match (self.identity.replay(), self.cutoff, &self.instance) {
                (Some((key, _)), Some(until), Some(instance)) => {
                    let who = caller(instance, self.cx);
                    self.chain
                        .owners
                        .replay
                        .claim_until(&who, key, until)
                        .await
                        .unwrap_or(false)
                }
                (None, None, _) => true,
                _ => false,
            }
        })
    }
}

impl PreparedNativeIdentity {
    /// Invoked once by the consumed DATA preparation owner; never retries the claim.
    pub(crate) async fn claim_classified(&self) -> super::native_admin::NativeReplayClaim {
        use super::native_admin::NativeReplayClaim;
        match (self.identity.replay(), self.cutoff, &self.instance) {
            (Some((key, _)), Some(until), Some(instance)) => {
                let who = caller(instance, self.cx);
                match self.chain.owners.replay.claim_until(&who, key, until).await {
                    Ok(true) => NativeReplayClaim::Claimed,
                    Ok(false) => NativeReplayClaim::Duplicate,
                    Err(error) => NativeReplayClaim::Unknown(error),
                }
            }
            (None, None, _) => NativeReplayClaim::Claimed,
            _ => NativeReplayClaim::Inconsistent,
        }
    }

    pub fn snapshot(&self) -> &Arc<ChargedRequestSnapshot> {
        &self.request
    }
    pub fn provider(&self) -> &str {
        match (&self.instance, &self.origin) {
            (Some(instance), _) => &instance.opened.who.name,
            (None, Origin::Keys) => KEYS,
            (None, Origin::Issued(_)) => ISSUED,
            (None, Origin::Ticket { .. }) => TICKET,
            (None, Origin::Anonymous | Origin::Instance) => ANONYMOUS,
        }
    }
    /// The provider's name as a verdict holds it: the instance's own shared name, not a copy.
    pub(crate) fn provider_text(&self) -> busbar_contract::kept::Text {
        match (&self.instance, &self.origin) {
            (Some(instance), _) => {
                busbar_contract::kept::Text::from(Arc::clone(&instance.opened.who.name))
            }
            (None, Origin::Keys) => busbar_contract::kept::Text::fixed(KEYS),
            (None, Origin::Issued(_)) => busbar_contract::kept::Text::fixed(ISSUED),
            (None, Origin::Ticket { .. }) => busbar_contract::kept::Text::fixed(TICKET),
            (None, Origin::Anonymous | Origin::Instance) => {
                busbar_contract::kept::Text::fixed(ANONYMOUS)
            }
        }
    }
    /// Whether this is the anonymous principal: the built-in member `anonymous` admitted a caller
    /// that presented no credential. Stated by the constructor, never inferred from an empty
    /// instance: a caller a ticket admitted or whose core-signed token `keys` verified is never
    /// anonymous and never earns `role_bindings.anonymous`.
    pub fn is_anonymous(&self) -> bool {
        matches!(self.origin, Origin::Anonymous)
    }
    /// The issuer's governed key of a request a core ticket admitted, if this is one.
    pub(crate) fn ticket_key(&self) -> Option<&Arc<busbar_contract::records::VirtualKey>> {
        match &self.origin {
            Origin::Ticket { key, .. } => Some(key),
            Origin::Instance | Origin::Anonymous | Origin::Keys | Origin::Issued(_) => None,
        }
    }
    /// The record its plane stored with the ticket that admitted this request (empty when it
    /// stored none); `None` when no ticket did.
    pub(crate) fn ticket_record(&self) -> Option<&[u8]> {
        match &self.origin {
            Origin::Ticket { record, .. } => Some(&record[..]),
            Origin::Instance | Origin::Anonymous | Origin::Keys | Origin::Issued(_) => None,
        }
    }
    /// The resource (`<kind>:<value>`) the credential that admitted this request was issued for,
    /// where a holder route admitted it as a step of its chain; `None` for every other identity.
    pub(crate) fn issued_for(&self) -> Option<&str> {
        match &self.origin {
            Origin::Ticket { issued_for, .. } => issued_for.as_deref(),
            Origin::Instance | Origin::Anonymous | Origin::Keys | Origin::Issued(_) => None,
        }
    }
    /// The core-signed token the built-in member `keys` verified for this identity, if it is one.
    pub(crate) fn core_key(&self) -> Option<&super::native_keys::CoreKey> {
        self.core.as_ref()
    }
    /// Only the built-in keys verifier can supply a bearer for a credential intent.
    pub(crate) fn credential_key(&self) -> Option<&super::native_keys::CoreKey> {
        match self.origin {
            Origin::Keys => self.core_key(),
            Origin::Anonymous | Origin::Ticket { .. } | Origin::Instance | Origin::Issued(_) => {
                None
            }
        }
    }
    /// The claims of the delegated token that admitted this identity, when one did.
    pub(crate) fn delegate(&self) -> Option<&crate::governance::delegate_token::DelegateClaims> {
        self.core
            .as_ref()
            .and_then(super::native_keys::CoreKey::delegate)
    }
    /// What core's issuer asserts about the credential that admitted this identity, if one did.
    pub(crate) fn issued(&self) -> Option<&crate::issuer::seam::Issued> {
        match &self.origin {
            Origin::Issued(issued) => Some(issued),
            Origin::Instance | Origin::Anonymous | Origin::Keys | Origin::Ticket { .. } => None,
        }
    }
    /// The issued kind of the credential that admitted this identity, when the chain instance
    /// that verified it declares that kind and the operator grants it to the instance
    /// (an identity source's `issued_kinds`): the identity's subject is then
    /// the public id of a credential core issued to a governed key.
    pub(crate) fn issued_kind(&self) -> Option<&str> {
        let instance = match (&self.origin, &self.instance) {
            (Origin::Instance, Some(instance)) => instance,
            _ => return None,
        };
        let kind = instance.opened.port.issued_kind()?;
        self.chain
            .owners
            .issued
            .granted(instance.opened.who.instance, kind)
            .then_some(kind)
    }
    /// When the standing of `key`, the governed key this identity earned, ends (Unix seconds;
    /// `None` = no expiry): the row's `expires_at`, or the expiry of the core-signed token or of
    /// the issued grant that admitted it, whichever is first.
    pub(crate) fn standing_until(&self, key: &busbar_contract::records::VirtualKey) -> Option<u64> {
        let token = self
            .core
            .as_ref()
            .map(super::native_keys::CoreKey::expires_at)
            .or_else(|| self.issued().map(|issued| issued.live_until_s));
        match (key.expires_at, token) {
            (Some(row), Some(token)) => Some(row.min(token)),
            (row, token) => row.or(token),
        }
    }
    pub fn identity(&self) -> &busbar_ports::auth::Identity {
        &self.identity
    }
    pub(crate) fn belongs_to(&self, chain: &Arc<NativeChain>) -> bool {
        Arc::ptr_eq(&self.chain, chain)
    }
    /// Refreshes expiry/hold facts without resolving or discarding a governed key.
    pub(crate) fn fresh(&self, now_s: u64) -> Result<(), u32> {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one monotonic clock read per re-judge of a prepared identity against its request deadline (fixed at admission); no allocation, and an earlier op reading could admit a passed deadline"
            )
        )]
        if self.identity.subject().is_empty()
            || self
                .identity
                .expires_at_s()
                .is_some_and(|until| now_s >= until)
            // VF_LIVE_UNTIL (KA-F7): the verifying instance's stated standing has ended.
            || self
                .identity
                .live_until_s()
                .is_some_and(|until| now_s >= until)
            // The issuer's grant has ended.
            || self.issued().is_some_and(|issued| now_s >= issued.live_until_s)
            || self.cutoff.is_some_and(|until| now_s >= until)
            || std::time::Instant::now() >= self.cx.deadline
            || self.instance.as_ref().is_some_and(|instance| {
                crate::holds::held_by(Some(&instance.holds), self.identity.subject()).is_some()
            })
        {
            return Err(busbar_plugin_abi::fail::refused::R_POLICY);
        }
        Ok(())
    }
}
