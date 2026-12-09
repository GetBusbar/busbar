// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PRODUCTION FAR END (`BUSBAR-1.6.0.md` Part 3, §12 "The route pump"; THE DESIGN, §5 "One
//! outbound request, kernel to wire", section 6): the kernel's egress walk for one unit, one attempt at a
//! time, as the pump asks for it. The driver builds no second walk: every pick is the egress
//! unit's own stepper ([`Walk`]) — the pick over the member set with its breaker and its permits, the
//! member set's exhaustion terminals and their Retry-After floor — and the breaker's classification of
//! the far end's status and its record ([`Breaker::judge`], [`Breaker::observe`]) are the egress
//! unit's ports. This file keeps the attempt and the wire, which is the connector's.
//!
//! Per attempt, in order:
//!
//! 1. [`FarEnd::member`]: the walk's next step (breaker admit + permit, probe owned by the
//!    attempt), or the member set's terminal: the shed with its Retry-After floor, the spill into a
//!    fallback member set, the one breaker bypass (least-bad), or the bounded wait for a permit (queue).
//! 2. [`FarEnd::send`]: the durable dispatch record, then ONE `fields` call to the member's auth
//!    binding (THE DESIGN, section 6: the kernel's one call, no kernel-side cache), whose fields lead the
//!    head before the plane's (1.5.5's egress order), then the connector's open on the plane's declared need, at the target
//!    the member's sealed `base_url` and the plane's path spell. The connector judges and pins the
//!    address and dials exactly it (CONNECTOR-19), so a name's refusal keeps 1.5.5's timing.
//! 3. [`FarEnd::next`]: the connector's pieces, read through the task's own waker
//!    ([`super::EgressConns::poll_read_fields`]). On the first status the breaker classifies it (the step-24
//!    `Disposition`, 1.5.5's attempt classifier): a success is recorded and spends one unit of the
//!    member's lifetime budget; a caller fault is relayed to the plane as it came; a hard failure
//!    (a rejected key: 401/403) takes the member down across every member set and is relayed to the
//!    plane, whose verdict decides (an auth failure ends the unit, rendered in the caller's own
//!    wire format; a billing one asks to retry); an attempt presenting the caller's own credential
//!    reads its 401/403 as the caller's fault (the breaker table's owner column) and records nothing;
//!    a transient failure is recorded and the piece fails over before the plane sees it. A failure before any answer — refused, reset, the attempt's cap —
//!    fails over too.
//! 4. [`FarEnd::write`], for a duplex session's HELD far end only: once the attempt's far end has
//!    answered, each later turn's frame goes into the same connection (`Conns::write`, one message
//!    per frame), never a second dial; the reads of step 3 go on until its answer ends.
//!
//! Deadlines are 1.5.5's: the walk's whole budget is the member set's request timeout, measured from the
//! unit's start; the first answer is bounded by the member's attempt cap (never beyond what the walk
//! has left); the whole send by the walk's remaining budget, or the stream ceiling for a streamed
//! answer (the plane's stated one, else the deployment's). For a streamed send the ceiling covers the
//! wait for the first header too: that wait is the shorter of the attempt cap and what the ceiling
//! leaves, never past the walk's budget. A plane that states a stream ceiling
//! also has it stamped as the unit's deadline once the route is known ([`Egress::deadline_ns`]).
//!
//! The kernel names no plane here and no plugin: the connection table is the kernel's own
//! [`super::EgressConns`] (the connector's calls as closures), the auth binding the contract's
//! [`OutboundAuth`], and both are handed in by the composition root.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::auth_calls::codes::STYLE_NEEDS_HEADERS;
use busbar_contract::auth_calls::{AuthField, Fields, FieldsRequest, OutboundAuth};
use busbar_contract::caps::{CallId, Pass, ReasonCode, RefusalCode, Route};
use busbar_contract::clock::{Deadline, HostClock, Reading as HostReading};
use busbar_contract::conn::codes::CAUSE_FRAMER;
use busbar_contract::conn::codes::CAUSE_PROXY;
use busbar_contract::conn::{
    ConnCause, ConnError, ConnId, InstanceId, NeedId, OpenDesc, PieceKind,
};
use busbar_contract::kept::Text;
use busbar_contract::route::{AuthPoint, AuthPoints};
use busbar_contract::secure::SecureVec;
use busbar_contract::transport::codes::{
    FAULT_NONE, STATUS_CALLER_FAULT, STATUS_FAR_END_FAULT, STATUS_OTHER, STATUS_SUCCESS,
};
use busbar_contract::transport::wire::{WireFault, WireStatus, WireStatusClass};
use busbar_kernel_breaker::classify::CredentialOwner;
use busbar_kernel_egress::{
    ports::{
        disposition, net, AttemptOutcome, Breaker, Classified, DestinationId, Dispatched,
        Disposition, Journal, MemberPermits, Outcome, Permit, StatedLabels, Unavailable,
        UpstreamStatus,
    },
    upstream::ACCEPT_ENCODING,
    walk::budget_secs,
    Member, MemberSet, Shape, Shaped, Shed, Step, Taken, Walk, WalkPorts,
};

use super::hooks::{CandidateFacts, Constraint};
use super::port_upstream::Needs;
use super::route::{
    FarEnd, FarMessage, FarPiece, OutboundRequest, Pick, RIDE_FRAMED_MESSAGES, RIDE_MESSAGES,
};
use super::walk_telemetry::WalkTelemetry;

use busbar_contract::conn::CONTENT_LENGTH;

const READ_BYTES: usize = 16 * 1024;

const IDENTITY_CODING: &[u8] = b"identity";

const WRITE_PAUSE_MAX_MS: u64 = 64;

pub const DEFAULT_ERROR_BODY_MAX: usize = 256 * 1024;

/// The `action` word of the WARN log line (target `busbar::audit`) a member's far end refused at its handshake
/// as not the destination configured writes: its key moved from its pin, its certificate does not name the
/// host, or it chains to no root the destination trusts (OWNER RULING 6). The line names the member set, the member, the `trigger` (`pin_mismatch`,
/// `name_mismatch`, `unknown_issuer`) and the handshake's own words. It is a log line and a metric, NOT a durable audit record:
/// the one durable record of the refused handshake is the connector's `egress.tls_verification_failed`
/// (BUSBAR-5047), written once per refusal with the same trigger word.
pub const AUDIT_UPSTREAM_UNTRUSTED: &str = "upstream_untrusted";

/// One member's sealed route: the need the plane declared for it, the `base_url` the target is
/// joined onto, and its auth binding.
#[derive(Clone)]
pub struct MemberRoute {
    /// Shared configured authorization is never used for this route.
    pub connection_required: bool,
    /// The plane instance's declared need the connection opens on, resolved once at config load
    /// by the member's auth key ([`super::resolve_member_needs`]).
    pub need: NeedId,
    /// The provider's `base_url`, as the operator spelled it, less any `user:pass@` (row 74, F25:
    /// the root reads that userinfo into a basic credential that leads the auth binding's answers;
    /// this route holds none of its bytes).
    pub base_url: String,
    /// The auth binding the root opened at generation seal; `None` = no auth fields.
    pub auth: Option<AuthBinding>,
    /// The provider the member is served by: the metering row's provider column, as 1.5.5's
    /// `lane.provider` (v1.5.5 `crates/busbar/src/proxy/usage.rs` `ledger_and_meter`). Shared
    /// text, made once when the route is built: an attempt that names its provider copies nothing.
    pub provider: Text,
    /// Which of the far end's response head fields cross to the plane: its need's declared keep
    /// rule (THE DESIGN §5, "The response head and trailers": the kernel copies only those).
    pub keep: ResponseKeep,
    /// Every need bound for the member beside [`Self::need`], one per (transport, auth),
    /// each with its keep rule: a far request that names one of
    /// them (`OutboundRequest::need`) opens on it. Empty = the member rides [`Self::need`] alone.
    /// Keyed by the need: a far request naming one looks it up.
    pub rides: BTreeMap<NeedId, ResponseKeep>,
    /// The member's trust anchors: the far end's key pin and
    /// busbar's client identity, sealed into the connector at the egress's composition so every
    /// connection to the member, the walk's and the plane's own, is held to them. Default = none.
    pub anchors: busbar_contract::transport::trust::Anchors,
    /// Explicit per-need trust for independently declared destinations, keyed by the need.
    pub ride_anchors: BTreeMap<NeedId, busbar_contract::transport::trust::Anchors>,
    /// The base URL a bound need dials, where its transport spells the member's `base_url` in its
    /// own scheme (a framer composed over the base URL's carrier: the same authority and path, read
    /// by that framer); a need not listed dials [`Self::base_url`]. Composed where the route is built
    /// ([`Self::ride_messages`]), from core's scheme table. Keyed by the need.
    pub spelled: BTreeMap<NeedId, String>,
    /// The need [`Self::ride_messages`] bound as the member's framed ride, kept as it binds it:
    /// what [`Self::message_ride`] answers before the member's own `base_url`. `None` = none bound.
    pub framed_ride: Option<NeedId>,
    /// The member's connection's own `insecure_transport.accept` (`UpstreamDef::insecure_transport`): what
    /// every dial to this member is judged by in place of the unit's ([`UnitRoute::accept`], its plane
    /// section's). `None` = the connection states none, and the unit's acceptance judges the dial.
    pub accept: Option<busbar_plugin_sdk::host_side::caller::Accept>,
}

/// The need a far request opens on: its id, its keep rule and the base URL it dials.
#[derive(Clone, Copy)]
pub struct Ride<'a> {
    /// The need.
    pub need: NeedId,
    /// Its response-head rule.
    pub keep: &'a ResponseKeep,
    /// The base URL the far request's target is joined onto.
    pub base_url: &'a str,
}

impl MemberRoute {
    pub fn anchors_for(&self, need: NeedId) -> &busbar_contract::transport::trust::Anchors {
        self.ride_anchors.get(&need).unwrap_or(&self.anchors)
    }

    /// Binds `need` as the member's message transport ride when its base URL has a message transport spelling
    /// (the scheme-spelling helper in `config_validate::schemes`: `https` -> `wss`, `http` -> `ws`, the
    /// same authority and path), so a message-carrier request ([`Self::message_ride`]) is dialled
    /// there. The ride keeps the member's response-head rule, its auth binding and its anchors (it is
    /// the member's own origin: no [`Self::ride_anchors`] entry). The caller declares `need` and seals
    /// its anchors on the connection table as it does the member's own. Answers whether it bound one:
    /// a base URL already in a framed scheme is its own ride, and a need already bound is refused.
    pub fn ride_messages(&mut self, need: NeedId) -> bool {
        if need == self.need || self.rides.contains_key(&need) {
            return false;
        }
        let Some(spelled) = crate::config_validate::schemes::message_spelling(&self.base_url)
        else {
            return false;
        };
        self.rides.insert(need, self.keep.clone());
        self.spelled.insert(need, spelled);
        // The first framed ride bound is the one a framed request rides.
        self.framed_ride.get_or_insert(need);
        true
    }

    /// The need a message-carrier request rides, as a far request names it (its index plus one; `0` =
    /// the member's own): the bound need whose transport spells the member's base URL in a scheme the
    /// message carrier declares (`D_SCHEME`, core's scheme table), or the member's own when the operator
    /// spelled the provider's `base_url` that way. `None` = the member has no message transport ride: such a
    /// request is not sent to it.
    #[must_use]
    pub fn message_ride(&self) -> Option<u32> {
        fn message_transport(url: &str) -> bool {
            crate::config_validate::schemes::dial_scheme_of_url(url).is_ok_and(|scheme| {
                crate::config_validate::schemes::message_carrier().is_some_and(|message| {
                    scheme.carrier(busbar_plugin_sdk::plane::CARRIER_DEFAULT) == Ok(message)
                })
            })
        }
        // [`Self::ride_messages`] keeps the need it bound with a framed spelling.
        if let Some(need) = self.framed_ride {
            return need.0.checked_add(1);
        }
        message_transport(&self.base_url).then_some(0)
    }

    #[must_use]
    pub fn ride(&self, named: u32) -> Option<Ride<'_>> {
        let (need, keep) = match named.checked_sub(1) {
            Some(index) if self.need.0 != index => self
                .rides
                .get_key_value(&NeedId(index))
                .map(|(need, keep)| (*need, keep))?,
            _ => (self.need, &self.keep),
        };
        let base_url = self
            .spelled
            .get(&need)
            .map_or(self.base_url.as_str(), String::as_str);
        Some(Ride {
            need,
            keep,
            base_url,
        })
    }
}

/// A NEED'S RESPONSE-HEAD RULE, as its Statement declares it (`Need::keep_mode`,
/// `keep_response_headers`, `deny_response_headers`): the far end's head fields that reach the plane.
/// The default keeps nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseKeep {
    /// `KEEP_NAMED` or `KEEP_ALL_EXCEPT_DENIED`.
    pub mode: u32,
    /// Under `KEEP_NAMED`: the fields kept (lower-case).
    pub kept: Vec<String>,
    /// Under `KEEP_ALL_EXCEPT_DENIED`: the fields never kept beyond the kernel's own (lower-case).
    pub denied: Vec<String>,
}

impl ResponseKeep {
    #[must_use]
    pub fn keeps<'a>(&self, name: &str, nominated: impl IntoIterator<Item = &'a [u8]>) -> bool {
        busbar_contract::conn::codes::keeps_response_field_of(
            self.mode,
            &self.kept,
            &self.denied,
            name,
            nominated,
        )
    }
}

/// A member's auth binding: the auth instance, the handle its `open_outbound` answered, the
/// style's `STYLE_*` flags and the auth points it needs (what `fields` reads).
#[derive(Clone)]
pub struct ConfiguredAuthBinding {
    /// The auth instance serving the member's style.
    pub auth: Arc<dyn OutboundAuth>,
    /// The handle.
    pub handle: u64,
    /// `abi::auth::STYLE_NEEDS_HEADERS`.
    pub style_flags: u32,
    /// The style's `StyleDecl::points`: a style that signs the body states `HeadBody` and is
    /// called there with the whole body; any other is called at `Head`.
    pub points: AuthPoints,
    /// A binding refreshed off the request path (`auth_calls::PerRequestHandle`): its current
    /// handle is asked for each attempt, in place of `handle`; one that answers none refuses the
    /// unit `credential_unavailable`. `None` = the handle stands for the generation.
    pub per_request: Option<Arc<dyn busbar_contract::auth_calls::PerRequestHandle>>,
}

/// The existing configured owner and the native retained owner are separate call paths.
#[derive(Clone)]
pub enum AuthBinding {
    Configured(ConfiguredAuthBinding),
    Native(crate::auth_bindings::native::NativeRouteBindings),
    /// A caller-mode registration (STYLE_CALLER, `upstream_credentials: connection`): each attempt
    /// presents the walk's verified subject's own grant, or fails the exchange connect-required.
    Caller(crate::auth_bindings::native::CallerRouteBinding),
}
/// One attempt's credential form, resolved ONCE when the attempt is claimed (CORE-SIZE C11 T4): the
/// native row its `(member set, member, destination)` selects, which its send presents and whose
/// source ([`crate::auth_bindings::native::NativeBinding::owner`]) is the breaker table's owner column
/// and the plane's TGT_CALLER_OWNED. Nothing re-selects it for the attempt.
#[derive(Clone)]
enum AttemptCredential {
    /// The route's binding is not native (none, configured, or caller-mode): read off `route.auth`.
    Route,
    /// The native row the attempt selects.
    Native(crate::auth_bindings::native::SelectedCredential),
    /// The route's native bindings hold no row for the attempt: refused at its send.
    Unselected,
}

impl AttemptCredential {
    fn of(binding: Option<&AuthBinding>, member_set: &str, member: &Member) -> Self {
        match binding {
            Some(AuthBinding::Native(rows)) => rows
                .select(member_set, member.name.as_str(), member.destination)
                .map_or(Self::Unselected, |row| Self::Native(row.clone())),
            _ => Self::Route,
        }
    }

    /// Whose credential the attempt presents, read from its source: a native row's own source, or the
    /// caller's for a caller-mode binding (the verified caller's own grant).
    fn owner(&self, binding: Option<&AuthBinding>) -> CredentialOwner {
        match (self, binding) {
            (
                Self::Native(crate::auth_bindings::native::SelectedCredential::Required(native)),
                _,
            ) => native.owner(),
            (_, Some(AuthBinding::Caller(_))) => CredentialOwner::Caller,
            _ => CredentialOwner::Operator,
        }
    }

    /// The carrier of a Caller-source row (fixed at assembly); `None` for every other form.
    fn caller_carrier(&self) -> Option<&str> {
        match self {
            Self::Native(crate::auth_bindings::native::SelectedCredential::Required(native)) => {
                native.caller_carrier()
            }
            _ => None,
        }
    }

    /// What a refused resolution says of the caller's own key (CALLER-KEY rule 7, its cause as the resolution
    /// point stated it, never read back from a code): the carrier, and whether the key on it was refused
    /// (`true`) or absent (`false`). `None` for every refusal that is no fact about the caller's key.
    fn caller_refusal(
        &self,
        error: &crate::auth_bindings::native::CredentialRefusal,
    ) -> Option<(&str, bool)> {
        use crate::auth_bindings::native::CredentialRefusal;
        let refused = match error {
            CredentialRefusal::NoCallerKey => false,
            CredentialRefusal::CallerKeyRefused => true,
            CredentialRefusal::Port(_) => return None,
        };
        self.caller_carrier().map(|field| (field, refused))
    }
}

pub type BreakerSource = Arc<dyn Fn() -> Arc<dyn Breaker> + Send + Sync>;

#[must_use]
pub fn fixed_breaker(breaker: Arc<dyn Breaker>) -> BreakerSource {
    Arc::new(move || Arc::clone(&breaker))
}

pub struct Egress {
    pub caller: InstanceId,

    pub conns: Arc<super::EgressConns>,

    pub breaker: BreakerSource,

    pub capacity: Arc<MemberPermits>,

    pub clock: HostClock,

    pub journal: Arc<dyn Journal>,

    pub telemetry: Arc<WalkTelemetry>,

    /// The member sets, keyed by their names as shared text (made once, when the generation is built):
    /// a unit's route, its walk and its attempts share the key and copy no member set name.
    pub member_sets: foldhash::HashMap<Text, MemberSet>,

    pub routes: foldhash::HashMap<DestinationId, MemberRoute>,

    pub stream_ceiling_secs: u64,

    pub stated_ceiling_secs: u64,

    pub error_body_max: usize,

    /// The request body limit (`limits.request_body_max_bytes`): it bounds what an open-body attempt writes
    /// before its head (the opening and the `upstream` answer's queued messages).
    pub request_body_max: usize,

    /// The seat's Caller-source routes (CALLER-KEY rules 5 and 8), fixed at assembly ([`CallerRoutes`]): for each
    /// member set whose members are Caller sources, the carriers a walk of that set captures of the admitted head
    /// and the set's own refusal latch. `None`: the seat has no Caller-source member, and no walk on it captures
    /// anything (rule 9).
    pub caller_fields: Option<Arc<CallerRoutes>>,

    /// What the operator wrote of each member set's members for the ordering hooks (their tags and
    /// tier), by set, then by member name: what a walk of the set shows its hooks and its tag
    /// restrict narrows on. A set none of whose members wrote either is absent.
    pub described: foldhash::HashMap<Text, Arc<foldhash::HashMap<String, MemberFacts>>>,
}

/// One route's caller-credential refusals (CALLER-KEY rule 8): the minute its last audit row was written and the
/// repeats since, both atomics, so a refusal on the request path takes no lock
/// ([`crate::cold::far_end::caller_credential_refused`]). One per Caller-source member set ([`CallerRoutes`]).
#[derive(Debug, Default)]
pub struct CallerRefusals {
    pub(crate) minute: std::sync::atomic::AtomicU64,
    pub(crate) repeats: std::sync::atomic::AtomicU64,
}

/// One Caller-source member set's route facts ([`CallerRoutes`]).
#[derive(Debug)]
struct CallerRoute {
    /// The carriers its members read, each once, lowercase.
    fields: Box<[Box<str>]>,
    /// Its own refusal latch.
    refusals: CallerRefusals,
}

/// A seat's Caller-source routes (CALLER-KEY rules 5 and 8; designer 2A-sec P1, P4), fixed at assembly from each
/// member's one source: per member set with a Caller-source member, the carriers a walk of that set captures of
/// the admitted head (a walk of any other set captures nothing) and that set's own refusal latch (a set's
/// refusals are counted and audited under its own name). Read by a lookup of the set walked, never a scan.
#[derive(Debug, Default)]
pub struct CallerRoutes {
    routes: foldhash::HashMap<Box<str>, CallerRoute>,
}

impl CallerRoutes {
    /// The routes of `members` (the member set each is walked in, its source). `None` when no member is a Caller
    /// source: such a seat holds no routes (rule 9).
    #[must_use]
    pub fn of<'s>(
        members: impl IntoIterator<
            Item = (
                &'s str,
                &'s crate::auth_bindings::caller_source::UpstreamCredentialSource,
            ),
        >,
    ) -> Option<Arc<Self>> {
        let mut sets: std::collections::BTreeMap<&str, Vec<Box<str>>> =
            std::collections::BTreeMap::new();
        for (set, source) in members {
            let crate::auth_bindings::caller_source::UpstreamCredentialSource::Caller(carrier) =
                source
            else {
                continue;
            };
            let fields = sets.entry(set).or_default();
            if !fields
                .iter()
                .any(|field| field.eq_ignore_ascii_case(carrier.field()))
            {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "construction: once per seat assembly, bounded by the configured passthrough members and their carrier fields"
                    )
                )]
                fields.push(carrier.field().to_ascii_lowercase().into());
            }
        }
        (!sets.is_empty()).then(|| {
            Arc::new(Self {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "construction: once per seat assembly, bounded by the configured passthrough members and their carrier fields"
                    )
                )]
                routes: sets
                    .into_iter()
                    .map(|(set, fields)| {
                        (
                            Box::<str>::from(set),
                            CallerRoute {
                                #[cfg_attr(
                                    not(test),
                                    expect(
                                        clippy::disallowed_methods,
                                        reason = "construction: once per seat assembly, bounded by the configured passthrough members and their carrier fields"
                                    )
                                )]
                                fields: fields.into_boxed_slice(),
                                refusals: CallerRefusals::default(),
                            },
                        )
                    })
                    .collect(),
            })
        })
    }

    /// The carriers a walk of `member_set` captures of the admitted head; `None` for a set with no Caller-source
    /// member (its walk captures nothing).
    #[must_use]
    pub fn fields(&self, member_set: &str) -> Option<&[Box<str>]> {
        self.routes.get(member_set).map(|route| &*route.fields)
    }

    /// The refusal latch of `member_set`'s route; `None` for a set with no Caller-source member.
    #[must_use]
    pub fn refusals(&self, member_set: &str) -> Option<&CallerRefusals> {
        self.routes.get(member_set).map(|route| &route.refusals)
    }
}

/// What one unit's walk is told at its start.
#[derive(Debug, Clone)]
pub struct UnitRoute {
    /// Native receipt grants retain full member identity, including the instance prefix. The
    /// receipt's own map, shared: a unit's route copies no grant.
    pub native_member_grants: Option<Arc<super::request_admission::MemberGrants>>,
    /// Core-owned member grants, keyed by the actual member set being walked.
    /// A present map denies member sets absent from it, including on fallback and retry.
    pub member_grants: Option<std::collections::BTreeMap<String, Vec<String>>>,
    /// Host-issued confinement of a nested dispatch to one configured member.
    /// Hook orderings and member set spill cannot widen this binding.
    pub allowed_member: Option<String>,
    /// XC-F10: the member a pinned walk of its failover member set offers first, ahead of every other
    /// member of the set whatever its tier (`RequestMemberSetReceipt::first`); `None` on every other walk.
    pub first: Option<Box<str>>,
    /// The configured provider the request names (the FORWARD's W_PROVIDER, plane revision 3): only the members
    /// that provider serves (their route's `provider`, exactly) are walked, on every member set, fallback and
    /// retry; `None` = no constraint (2A-sec W_PROVIDER ruling).
    pub provider: Option<Box<str>>,
    /// A host-bound child's member: only that member of the member set walked is taken, and no other
    /// member set, on fallback and retry too ([`Bound`]).
    pub bound: Option<Bound>,
    /// Deployment-level requirement independent of the plane's selected binding.
    pub connection_required: bool,
    /// The unit the walk serves; every dispatch
    /// record it writes names this unit.
    pub unit: busbar_contract::UnitKey,
    /// The member set the unit routes over: the member sets' own shared name for it ([`Egress::member_set_name`]).
    pub member_set: Text,
    /// The sticky-routing key, if any.
    pub affinity: Option<u64>,
    /// The caller asked for a streamed answer.
    pub wants_stream: bool,
    /// The dispatch record's leg.
    pub leg: u8,
    /// The carrier lines a Caller-source member reads its key from (CALLER-KEY rule 5), held wiped
    /// ([`crate::auth_bindings::caller_source::AdmittedHead`]), captured only for a walk of a Caller-source
    /// member set ([`CallerRoutes::fields`]); read in place only at the one resolution point
    /// (`NativeBinding::credential`), never handed to the plane, wiped when the walk drops its route. `None`
    /// (and on every operator egress, probe and walk of another set): a Caller-source attempt has no
    /// credential and is refused (rule 7).
    pub admitted: Option<crate::auth_bindings::caller_source::AdmittedHead>,
    /// The verified ID_SUBJECT of the customer the walk serves: the subject whose own connection a
    /// caller-mode member presents ([`AuthBinding::Caller`]). `None` = no principal (and on every
    /// operator egress and probe): such a member then presents nothing and is never dialled.
    pub subject: Option<Arc<str>>,
    /// After a possible dispatch, relay an available answer and issue no further candidate.
    /// A proven pre-send refusal still allows the walk to choose another member.
    pub once: bool,
    /// The core-held `insecure_transport.accept` of the registration that owns this unit's exchanges
    /// (TRANSPORT-SECURITY-POLICY §3; #297 option A). Every dial this unit makes is judged by
    /// `transport_verdict` before the connector sees it: a plaintext target is refused unless the set
    /// holds PLAINTEXT, and an admitted plaintext dial carries that acceptance to the connector
    /// ([`OpenDesc::plaintext_accepted`]). A unit with no owning registration holds the empty set:
    /// verified TLS only. No loopback address or name is exempt.
    pub accept: busbar_plugin_sdk::host_side::caller::Accept,
}

/// The binding of a host-bound child to one member of one member set ([`UnitRoute::bound`]), named by the
/// member set's own shared texts: a member of `member_set` is taken when its operator name is `member`'s; no
/// member of any other member set is. `member` is `None` when the member set holds no such member (nothing is
/// taken).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bound {
    pub member_set: Text,
    pub member: Option<Text>,
}

impl Bound {
    /// Whether `member` of `member_set` may be taken.
    #[must_use]
    pub fn allows(&self, member_set: &str, member: &Member) -> bool {
        self.member_set == member_set
            && self.member.as_ref().is_some_and(|bound| {
                super::route::operator_name(bound.as_bytes())
                    == super::route::operator_name(member.name.as_bytes())
            })
    }
}

/// A reading's whole wall seconds: the scale the walk and the breaker state their deadlines in.
fn secs_of(at: HostReading) -> u64 {
    at.wall_ns / 1_000_000_000
}

/// A reading's monotonic milliseconds: the scale an attempt's cap is measured in.
fn millis_of(at: HostReading) -> u128 {
    u128::from(at.mono_ns / 1_000_000)
}

/// One reading of the egress clock's epoch seconds and monotonic microseconds, taken once where a step of the op
/// resumes (after its read or its open) and handed to what that step records.
#[derive(Clone, Copy)]
struct Clocked {
    secs: u64,
    micros: u128,
}

fn clocked(clock: &HostClock) -> Clocked {
    let at = clock.now();
    Clocked {
        secs: secs_of(at),
        micros: u128::from(at.mono_ns / 1_000),
    }
}

/// The dial step's one reading: epoch seconds, the egress clock's milliseconds, and the node's monotonic instant a
/// port call's deadline is set from.
#[derive(Clone, Copy)]
struct Dialing {
    secs: u64,
    millis: u128,
    mono_ns: u64,
    at: std::time::Instant,
}

fn dialing(clock: &HostClock) -> Dialing {
    let at = clock.now();
    Dialing {
        secs: secs_of(at),
        millis: millis_of(at),
        mono_ns: at.mono_ns,
        at: clock.instant(Deadline::at(at.mono_ns)),
    }
}

/// Whether `url`'s scheme is a secured one: what the transport declaring it states (`D_SCHEME` SCH_TLS,
/// core's scheme table, KR-B15). A scheme no admitted transport declares is not.
fn url_is_tls(url: &str) -> bool {
    crate::config_validate::schemes::dial_scheme_of_url(url).is_ok_and(|scheme| scheme.secured)
}

/// Whether `url` may be dialled under `accept`: `transport_verdict` with the TLS mode the URL's scheme states
/// ([`url_is_tls`]). `WaiveVerify` still dials verified: the connector's open takes no unverified mode, which
/// is stricter than the acceptance allows, never looser.
#[must_use]
pub(super) fn dial_admitted(
    accept: busbar_plugin_sdk::host_side::caller::Accept,
    url: &str,
) -> bool {
    use busbar_plugin_sdk::host_side::caller::{transport_verdict, Verdict};
    use busbar_plugin_sdk::need::need_flag::{TLS_NONE, TLS_REQUIRED};
    let tls = if url_is_tls(url) {
        TLS_REQUIRED
    } else {
        TLS_NONE
    };
    !matches!(transport_verdict(accept, tls, url), Verdict::Refuse)
}

impl Default for UnitRoute {
    fn default() -> Self {
        UnitRoute {
            native_member_grants: None,
            member_grants: None,
            allowed_member: None,
            first: None,
            provider: None,
            bound: None,
            connection_required: false,
            unit: busbar_contract::UnitKey::new(0),
            member_set: Text::EMPTY,
            affinity: None,
            wants_stream: false,
            leg: 0,
            admitted: None,
            subject: None,
            once: false,
            accept: busbar_plugin_sdk::host_side::caller::Accept::default(),
        }
    }
}

impl Egress {
    /// RC2 (designer 2A-sec-B 16:32): every member set holding a Caller-source native binding has its own route in
    /// [`Self::caller_fields`] (its carriers and its own refusal latch). The seat assembly refuses an egress that
    /// fails this, so a Caller-source attempt's refusal always finds its set's own latch: no fallback latch exists,
    /// and one set's refusals are never counted under another's.
    ///
    /// # Errors
    /// The refusal text naming the first such set with no route.
    pub fn caller_routes_cover(&self) -> Result<(), String> {
        let routed = |set: &str| {
            self.caller_fields
                .as_deref()
                .is_some_and(|routes| routes.refusals(set).is_some())
        };
        for route in self.routes.values() {
            let Some(AuthBinding::Native(rows)) = &route.auth else {
                continue;
            };
            if let Some(set) = rows.caller_sets().find(|&set| !routed(set)) {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_macros,
                        reason = "config validation: once per seat assembly; the refusal text is sized by one configured member-set name"
                    )
                )]
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "config validation: once per seat assembly; the refusal text is sized by one configured member-set name"
                    )
                )]
                return Err(format!(
                    "member set `{set}` holds a passthrough member but the seat assembled no caller route for it"
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn budget_secs(&self, member_set: &str) -> u64 {
        budget_secs(&self.member_sets, member_set)
    }

    /// `member_set` by the shared name this generation holds it under: the member sets' own key, so a unit
    /// that routes over it copies no name. A member set the generation does not hold is named by no text
    /// (`Text::EMPTY`): its walk ends at once, on its refusal, and nothing it records or shows
    /// reads the name (no member set, member, candidate or scope is found under it).
    #[must_use]
    pub fn member_set_name(&self, member_set: &str) -> Text {
        self.member_sets
            .get_key_value(member_set)
            .map_or(Text::EMPTY, |(name, _)| name.clone())
    }

    fn ports<'p>(&'p self, breaker: &'p dyn Breaker) -> WalkPorts<'p> {
        WalkPorts {
            breaker,
            capacity: self.capacity.as_ref(),
            clock: &self.clock,
            sets: &self.member_sets,
        }
    }

    #[must_use]
    pub fn deadline_ns(&self, route: &UnitRoute, now_ns: u64) -> u64 {
        if !route.wants_stream || self.stated_ceiling_secs == 0 {
            return 0;
        }
        now_ns.saturating_add(self.stated_ceiling_secs.saturating_mul(1_000_000_000))
    }

    fn send_ceiling_secs(&self) -> u64 {
        if self.stated_ceiling_secs == 0 {
            self.stream_ceiling_secs
        } else {
            self.stated_ceiling_secs
        }
    }

    #[must_use]
    pub fn unit(&self, mut route: UnitRoute) -> EgressFarEnd<'_> {
        route.once |= self
            .member_sets
            .get(route.member_set.as_str())
            .is_some_and(|set| set.once);
        let breaker = (self.breaker)();
        let walk = Walk::start(
            &self.ports(breaker.as_ref()),
            &route.member_set,
            self.clock.now(),
        );
        EgressFarEnd {
            egress: self,
            breaker,
            route,
            state: Mutex::new(State {
                walk,
                retiring: 0,
                walking: false,
                walk_refusal: None,
                live: None,
                completed: None,
                probe: None,
                refused: None,
                unsent: None,
                local: None,
                credential_refused: false,
                own_fault: false,
                connect_required: None,
                caller_attempt: None,
                challenge_url: None,
                challenge_denied: false,
                caller_carrier: None,
                caller_key_refused: false,
                attempts: 0,
                untrusted_refused: 0,
                untrusted_held: 0,
                passed_over: 0,
                sent: false,
                failed: None,
                probe_read: None,
            }),
            probe_of: None,
            described: None,
            constraint: Mutex::new(None),
            needs: Mutex::new(Needs::default()),
            scratch: Mutex::new(Vec::new()),
            url: Mutex::new(String::new()),
            tiers: Mutex::new(Vec::new()),
        }
    }

    /// A native probe retains the exact configured member set/member selection. A member whose selected
    /// row takes no credential (a keyless provider, `api_key: none`) is never probed: a probe of it
    /// says nothing about a lane that never authenticates (docs/configuration.md, health). A
    /// member with no credential of its own (a Caller source) is not assembled into the probe set
    /// (`plane_seats::probe_targets`); probed anyway, it holds no admitted head and presents nothing.
    pub fn probe_selected(
        &self,
        member_set: &str,
        qualified_member: &str,
        destination: DestinationId,
        timeout: Duration,
    ) -> Option<EgressFarEnd<'_>> {
        self.probe_selected_as(member_set, qualified_member, destination, timeout, false)
    }

    /// [`Self::probe_selected`] for a SIGHTING (`sighting`): a member whose selected row takes no credential is
    /// reached too, since a sighting reads the listing and judges no credential. A caller-mode member is still never
    /// reached (it holds no credential of its own to present).
    pub fn probe_selected_as(
        &self,
        member_set: &str,
        qualified_member: &str,
        destination: DestinationId,
        timeout: Duration,
        sighting: bool,
    ) -> Option<EgressFarEnd<'_>> {
        let route = self.routes.get(&destination)?;
        match route.auth.as_ref() {
            Some(AuthBinding::Native(bindings)) => {
                if !sighting
                    && matches!(
                        bindings
                            .select(member_set, qualified_member, destination)
                            .ok()?,
                        crate::auth_bindings::native::SelectedCredential::None
                    )
                {
                    return None;
                }
            }
            Some(AuthBinding::Caller(_)) => return None,
            _ => {}
        }
        let (name, found) = self.member_sets.get_key_value(member_set)?;
        let member = found
            .members()
            .iter()
            .find(|member| member.name == qualified_member && member.destination == destination)?
            .clone();
        Some(self.probe_member(name.clone(), member, timeout))
    }

    pub(crate) fn probe_member(
        &self,
        member_set: Text,
        member: Member,
        timeout: Duration,
    ) -> EgressFarEnd<'_> {
        let destination = member.destination;
        let breaker = (self.breaker)();
        let walk = Walk::pinned(timeout.as_secs().max(1), self.clock.now());
        EgressFarEnd {
            egress: self,
            breaker,
            route: UnitRoute {
                member_set,
                ..UnitRoute::default()
            },
            state: Mutex::new(State {
                walk,
                retiring: 0,
                walking: false,
                walk_refusal: None,
                live: None,
                completed: None,
                probe: Some(member),
                refused: None,
                unsent: None,
                local: None,
                credential_refused: false,
                own_fault: false,
                connect_required: None,
                caller_attempt: None,
                challenge_url: None,
                challenge_denied: false,
                caller_carrier: None,
                caller_key_refused: false,
                attempts: 0,
                untrusted_refused: 0,
                untrusted_held: 0,
                passed_over: 0,
                sent: false,
                failed: None,
                probe_read: None,
            }),
            probe_of: Some(destination),
            described: None,
            constraint: Mutex::new(None),
            needs: Mutex::new(Needs::default()),
            scratch: Mutex::new(Vec::new()),
            url: Mutex::new(String::new()),
            tiers: Mutex::new(Vec::new()),
        }
    }
}

struct Live {
    member_set: Text,
    member: Member,
    permit: Option<Permit>,

    probe: Option<u64>,
    conn: Option<ConnId>,
    record: Dispatched,

    degraded: bool,

    /// The attempt's credential form, resolved once when it was claimed ([`AttemptCredential`]).
    credential: AttemptCredential,
    /// Whose credential the attempt presents, read from its source ([`AttemptCredential::owner`]): the
    /// breaker table's owner column and the plane's TGT_CALLER_OWNED.
    owner: CredentialOwner,

    anchor_ms: u128,
    attempt_start_ms: u128,
    /// The dial step's monotonic reading, in microseconds (0 = not dialled): what the answer head's
    /// own reading measures the member's head time from ([`Breaker::record_head_time`]).
    attempt_start_us: u128,
    journaled: bool,

    answered: bool,
    plane_fault: bool,
    /// A previous attempt or an accepted write proves this walk sent bytes.
    sent_before_open: bool,

    spent: bool,

    delivered: bool,

    ended: bool,

    error_left: Option<usize>,

    /// The need the attempt's far request named (`OutboundRequest::need`): its keep rule is the route's, read
    /// by borrow when the head arrives. `None` until the attempt's open succeeds (keeps nothing).
    need: Option<u32>,

    /// The attempt rides the member's message transport: after its 101 the body pieces are message
    /// pieces ([`FarPiece::message`]) and the engine's close is a frame ([`FarEnd::close`]).
    messages: bool,
    write_closed: bool,
    chain: Option<SecureVec>,
    frame_auth: Option<Arc<crate::auth_bindings::native::NativeBinding>>,

    /// The attempt opened its request body (`OutboundRequest::open_body`): a write before its head is more
    /// of that body, and only an orderly close ends it ([`FarEnd::close`]).
    open_body: bool,

    /// What the request body limit (`Egress::request_body_max`) leaves for the writes before the head, the
    /// opening counted: a write past it is refused, and the attempt fails on its head read.
    open_left: usize,

    unjudged: Option<Unjudged>,

    failing: Option<Classified>,

    stated: Option<StatedLabels>,

    taken: bool,

    kept: bool,

    call: CallId,
}

impl Live {
    fn head_wait(&self, now: u128, remaining: u64) -> u64 {
        self.member.attempt_timeout_ms.map_or(remaining, |cap| {
            let elapsed =
                u64::try_from(now.saturating_sub(self.attempt_start_ms)).unwrap_or(u64::MAX);
            cap.saturating_sub(elapsed).min(remaining)
        })
    }
}

struct FrameWrite<'a, 'e> {
    far: &'a EgressFarEnd<'e>,
    attempt: u32,
    destination: DestinationId,
    complete: bool,
}

impl Drop for FrameWrite<'_, '_> {
    fn drop(&mut self) {
        if !self.complete {
            self.far.cut_attempt(self.attempt, self.destination);
        }
    }
}

/// The transport's reading of a relayed answer, held for the plane's.
#[derive(Clone)]
struct Unjudged {
    /// The transport's classification.
    classified: Classified,
    /// The frame's class (the fee leg), so the plane's reading is classified as an answer.
    class: Option<WireStatusClass>,
    /// The answer's numbered status, carried beside the plane's reading as it was beside the
    /// transport's.
    code: Option<WireStatus>,
    /// The wait the answer stated.
    retry_after: Option<u64>,
    /// The answer's head was already recorded as a success: a reading of the answer that is a
    /// success again records nothing more (one answer, one success).
    after_success: bool,
    /// The plane's verdict on this reading, with its reason, once the plane classified it: held
    /// BY VALUE with the reading, so whoever records the reading (the plane's judgement, or a
    /// settle, retirement or drop that comes first) records the plane's verdict and its reason.
    plane: Option<PlaneVerdict>,
}

/// The plane's failing verdict on a held reading (a `FAULT_*` code) and its reason in its own
/// words (an operator diagnostic, `None` when it stated none).
#[derive(Clone)]
struct PlaneVerdict {
    fault: u8,
    reason: Option<Box<str>>,
}

impl Unjudged {
    fn success() -> Self {
        Self {
            classified: Classified {
                disposition: Disposition::ClientFault,
                outcome: Outcome::Success,
                label: Disposition::ClientFault.label(),
            },
            class: Some(WireStatusClass::Success),
            code: None,
            retry_after: None,
            after_success: true,
            plane: None,
        }
    }
}

impl Live {
    /// Hold the plane's failing verdict `fault` and its `reason` on the reading in hand, by value.
    /// No reading held: nothing for the verdict to ride, and nothing is kept.
    fn hold_plane_verdict(&mut self, fault: u8, reason: Option<&str>) {
        let Some(held) = self.unjudged.as_mut() else {
            return;
        };
        held.plane = Some(PlaneVerdict {
            fault,
            reason: reason.map(Box::from),
        });
        self.plane_fault = true;
    }
}

fn wire_code(piece: &busbar_contract::conn::Piece) -> Option<WireStatus> {
    let namespace = piece.status_namespace.as_deref()?;
    if namespace.is_empty()
        || namespace.len() > busbar_contract::transport::codes::MAX_NAMESPACE_BYTES
    {
        return None;
    }
    piece
        .status_code
        .map(|code| WireStatus::new(namespace, code))
}

struct State {
    walk: Walk,

    walking: bool,

    retiring: usize,
    walk_refusal: Option<Shed>,
    live: Option<Live>,
    // A fully consumed response can authorize one new exchange on this same member.
    completed: Option<(Text, Member, CallId)>,
    probe: Option<Member>,

    refused: Option<ReasonCode>,

    unsent: Option<RefusalCode>,

    /// The host's OWN fault refused this unit (its outbound framer could not render the request):
    /// audited whether or not bytes were handed to the connection, since the member did nothing.
    local: Option<RefusalCode>,
    /// The attempt in hand failed on its member's own credential. Attempt-scoped, as `unsent`
    /// is: both are cleared when each attempt is installed (`EgressFarEnd::admit_taken`).
    credential_refused: bool,
    /// Core itself ended the attempt in hand, not its far end: its own time limit, or a message it could not
    /// send. Attempt-scoped, as `credential_refused` is.
    own_fault: bool,
    /// The attempt in hand was refused for want of the caller's own connection (a caller-mode member, IF
    /// §12.12): the `RF_CONNECT_URL` minted for the caller, empty when none could be. Attempt-scoped, as
    /// `credential_refused` is.
    connect_required: Option<Box<str>>,
    /// The attempt in hand went to a caller-mode member (IF §12.12): its binding, and whether it presented the
    /// caller's stored grant (`false` = the C1 uncredentialed first contact of a STYLE_CHALLENGE member).
    /// Attempt-scoped, as `connect_required` is: what the member's challenge (F_MEMBER_REFUSAL) settles.
    caller_attempt: Option<(crate::auth_bindings::native::CallerRouteBinding, bool)>,
    /// C4: the `RF_CONNECT_URL` minted with the FIRST member challenge of the walk (empty when none could be).
    /// Walk-scoped, never cleared by a later attempt: read only when the walk ends with no success.
    challenge_url: Option<Box<str>>,
    /// C3: a member challenge of the walk found the caller's challenged re-authorizations at their cap. Walk-scoped.
    challenge_denied: bool,
    /// The attempt in hand was a Caller-source member refused for the caller's own key (CALLER-KEY rule 7): the
    /// carrier's field name. Attempt-scoped, as `credential_refused` is.
    caller_carrier: Option<Box<str>>,
    /// With `caller_carrier`: the key on the carrier was refused (by the member's outbound auth or the
    /// upstream), not absent. Attempt-scoped, as `credential_refused` is.
    caller_key_refused: bool,
    /// The attempts this walk installed, one per member dialled (`EgressFarEnd::claim_member`).
    /// Walk-scoped, never cleared by a later attempt.
    attempts: u32,
    /// Of `attempts`, those refused at the handshake because the far end is not the destination
    /// configured (`ConnCause::untrusted`). Walk-scoped. The walk ends not trusted (403) only when at
    /// least one was and every attempt was: none served and none failed for any other reason (a mixed
    /// walk is the ordinary 503, PM ruling UNTRUSTED-SIGNOFF point 3). [`FarEnd::untrusted`].
    untrusted_refused: u32,
    /// Of the members the walk's last pick passed over, those held out as not trusted (their member set's
    /// not-trusted hold, `Breaker::held_untrusted`), and those passed over for any other reason. Read once
    /// the walk is exhausted (cold), never on a pick that admits a member.
    untrusted_held: u32,
    passed_over: u32,

    sent: bool,

    failed: Option<&'static str>,

    /// A probe's far end only: its own reading of the probe's answer, by the request path's table (a
    /// success-class answer a success, else the breaker's classification of the transport's reading).
    /// Never recorded here: it is the round's finding only where the plane states none
    /// ([`EgressFarEnd::probe_read`]).
    probe_read: Option<Outcome>,
}

struct Walking<'a, 'e> {
    owner: &'a EgressFarEnd<'e>,
    walk: Walk,
}

impl Walking<'_, '_> {
    fn publish(&self) {
        self.owner.lock().walk = self.walk.clone();
    }
}

impl Drop for Walking<'_, '_> {
    fn drop(&mut self) {
        let mut w = self.owner.lock();
        if let Some(shed) = w.walk_refusal.take() {
            self.walk.refuse(shed);
        }
        w.walk = self.walk.clone();
        w.walking = false;
    }
}

struct Retiring<'a, 'e>(&'a EgressFarEnd<'e>);
impl Drop for Retiring<'_, '_> {
    fn drop(&mut self) {
        self.0.lock().retiring -= 1;
    }
}

struct Retirement<'a, 'e> {
    owner: &'a EgressFarEnd<'e>,
    live: Live,
}

impl Retirement<'_, '_> {
    fn finish(&mut self) {
        self.owner.record_unjudged(&mut self.live);
        let e = self.owner.egress;
        if let Some(conn) = self.live.conn.take() {
            let _closed = e.conns.close(e.caller, conn);
        }
        if let Some(epoch) = self.live.probe.take() {
            self.owner.breaker().release_probe(
                &self.live.member_set,
                self.live.member.destination,
                epoch,
                secs_of(e.clock.now()),
            );
        }
        if self.live.spent && !self.live.ended && !self.live.taken {
            self.live.spent = false;
            self.owner
                .breaker()
                .refund_budget(self.live.member.destination);
        }
        if self.live.journaled && !self.live.answered {
            self.live.answered = true;
            e.journal.abandoned(&self.live.record);
        }
        drop(self.live.permit.take());
    }
}

impl Drop for Retirement<'_, '_> {
    fn drop(&mut self) {
        self.finish();
    }
}

struct Reading {
    member_set: Text,
    metric_member_set: Text,
    destination: DestinationId,
    /// The attempt's credential owner: the breaker table's owner column for the plane's stated verdict.
    owner: CredentialOwner,
    probe: Option<u64>,
    stated: Option<StatedLabels>,
    reason: Option<Box<str>>,
    call: CallId,
    breaker: Arc<dyn Breaker>,
    clock: HostClock,
}

impl Reading {
    fn take(owner: &EgressFarEnd<'_>, live: &mut Live) -> Self {
        Reading {
            member_set: live.member_set.clone(),
            metric_member_set: EgressFarEnd::metric_member_set(&live.member_set, &live.member)
                .clone(),
            destination: live.member.destination,
            owner: live.owner,
            stated: live.stated.clone(),
            reason: None,
            call: live.call,
            breaker: owner.breaker.clone(),
            clock: owner.egress.clock.clone(),
            probe: live.probe.take(),
        }
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(epoch) = self.probe.take() {
            self.breaker.release_probe(
                &self.member_set,
                self.destination,
                epoch,
                secs_of(self.clock.now()),
            );
        }
    }
}

/// The free slots an uncapped member shows the ordering hooks: the candidate record's ceiling
/// (`CandidateRec.available_concurrency` is a u32). 1.5.5 realised an uncapped lane as an unbounded
/// one and fed its free permits (v1.5.5 crates/busbar/src/store/in_memory/availability.rs:687,
/// crates/busbar/src/proxy/hooks.rs:1036): more than any cap, so the record's ceiling.
const UNCAPPED_FREE: usize = u32::MAX as usize;

pub struct EgressFarEnd<'e> {
    egress: &'e Egress,

    breaker: Arc<dyn Breaker>,
    route: UnitRoute,
    state: Mutex<State>,

    probe_of: Option<DestinationId>,

    described: Option<Arc<foldhash::HashMap<String, MemberFacts>>>,

    constraint: Mutex<Option<Constraint>>,

    /// The needs (W_NEEDS) the walk's picks are made under: a member is taken only when its capacity
    /// meets every one. Raised in place when a retry elsewhere states a stricter need.
    needs: Mutex<Needs>,

    scratch: Mutex<Vec<u8>>,

    /// The attempt's joined target URL, reused attempt to attempt ([`UrlBuf`]).
    url: Mutex<String>,

    /// The tiers of a pick under a preferred set (`Constraint::prioritize`), each (outside the set,
    /// configured tier) once in order: reused pick to pick.
    tiers: Mutex<Vec<(bool, u32)>>,
}

/// What the operator states of one member for the hooks: its tags and its tier.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MemberFacts {
    /// The member's wire name, as the hooks name it (empty = the member's name).
    pub wire_name: Text,
    /// The operator's tags, shared with every candidate list that shows them.
    pub tags: Arc<[String]>,
    /// The operator's tier.
    pub tier: Option<Text>,
}

impl EgressFarEnd<'_> {
    /// The needs (W_NEEDS) the walk starts under: the FORWARD's.
    #[must_use]
    pub fn needing(self, needs: &Needs) -> Self {
        if !needs.is_empty() {
            self.held_needs().clone_from(needs);
        }
        self
    }

    fn held_needs(&self) -> std::sync::MutexGuard<'_, Needs> {
        self.needs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn described(mut self, facts: Arc<foldhash::HashMap<String, MemberFacts>>) -> Self {
        self.described = Some(facts);
        self
    }

    /// Judges every dial of this far end under the plane instance's core-held `accept` ([`UnitRoute::accept`]).
    #[must_use]
    pub fn accepting(mut self, accept: busbar_plugin_sdk::host_side::caller::Accept) -> Self {
        self.route.accept = accept;
        self
    }

    /// What the operator wrote of `member`: the facts this far end was described with, else the
    /// egress's for the set the unit routes over ([`Egress::described`]). Read only where a hook
    /// reads them (its candidates, its restrict), so a walk no hook reaches looks nothing up.
    fn facts_of(&self, member: &Member) -> Option<&MemberFacts> {
        self.described
            .as_deref()
            .or_else(|| {
                self.egress
                    .described
                    .get(self.route.member_set.as_str())
                    .map(|d| &**d)
            })
            .and_then(|d| d.get(member.name.as_str()))
    }

    fn tags_of(&self, member: &Member) -> &[String] {
        self.facts_of(member).map_or(&[], |f| &f.tags[..])
    }

    /// Whether `member` is served by the configured provider `word` (its route's `provider`, exactly): what a
    /// FORWARD's W_PROVIDER confines the walk to. A member with no route is served by none.
    fn served_by(&self, member: &Member, word: &str) -> bool {
        self.egress
            .routes
            .get(&member.destination)
            .is_some_and(|route| route.provider.as_str() == word)
    }

    /// Whether the unit's grants or binding narrow the members of a member set.
    fn narrows(&self) -> bool {
        self.route.native_member_grants.is_some()
            || self.route.member_grants.is_some()
            || self.route.allowed_member.is_some()
            || self.route.first.is_some()
            || self.route.provider.is_some()
            || self.route.bound.is_some()
    }

    /// Whether `m` survives the unit's grants and binding on `member_set` (every one present admits it)
    /// and its capacity meets every one of the request's `needs`.
    fn grants_member(&self, member_set: &str, m: &Member, needs: &Needs) -> bool {
        meets(needs, m)
            && self
                .route
                .native_member_grants
                .as_ref()
                .is_none_or(|grants| {
                    grants
                        .get(member_set)
                        .is_some_and(|allowed| allowed.contains(&m.name))
                })
            && self.route.member_grants.as_ref().is_none_or(|grants| {
                grants.get(member_set).is_some_and(|allowed| {
                    allowed.iter().any(|name| {
                        super::route::operator_name(m.name.as_bytes()) == name.as_bytes()
                    })
                })
            })
            && self.route.allowed_member.as_ref().is_none_or(|allowed| {
                super::route::operator_name(m.name.as_bytes()) == allowed.as_bytes()
            })
            && self
                .route
                .provider
                .as_deref()
                .is_none_or(|word| self.served_by(m, word))
            && self
                .route
                .bound
                .as_ref()
                .is_none_or(|bound| bound.allows(member_set, m))
    }

    /// XC-F10: `m` as the walk takes it. On a pinned walk of its failover member set (`UnitRoute::first`), the
    /// primary set's pinned member is at tier 0 and every other member one tier behind its own, so the
    /// pinned member is offered first and the set's own order stands behind it.
    fn first_ahead(&self, m: &Member, primary: bool) -> Member {
        let mut member = m.clone();
        if let Some(first) = self.route.first.as_deref().filter(|_| primary) {
            member.tier = if super::route::operator_name(m.name.as_bytes()) == first.as_bytes() {
                0
            } else {
                m.tier.saturating_add(1)
            };
        }
        member
    }

    /// The members are lent: with no constraint, grant or binding, or one that leaves them as they
    /// are, the answer names them as lent and no member is copied. A grant or a binding narrows
    /// the list in the same pass that copies it into the walk's lent `kept` (each member copied
    /// once, only when kept). `order` takes the hooks' order of them, naming only kept members.
    fn constrained(
        &self,
        member_set: &str,
        members: &[Member],
        primary: bool,
        order: &mut Vec<DestinationId>,
        kept: &mut Vec<Member>,
    ) -> Result<Shaped, ()> {
        let constraint = self
            .constraint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // The request's needs narrow the list too, to the members whose capacity meets every one.
        let needs = self.held_needs();
        let narrows = self.narrows() || members.iter().any(|m| !meets(&needs, m));
        let Some(c) = constraint else {
            if !narrows {
                return Ok(Shaped::AsLent);
            }
            kept.extend(
                members
                    .iter()
                    .filter(|m| self.grants_member(member_set, m, &needs))
                    .map(|m| self.first_ahead(m, primary)),
            );
            return Ok(Shaped::Kept);
        };
        if primary {
            let keeps = |i: usize| c.keep.as_ref().is_none_or(|keep| keep.contains(&i));
            let shaped = if c.prioritize.is_none() && !narrows && (0..members.len()).all(keeps) {
                Shaped::AsLent
            } else {
                // The preferred set is a group, never an ordering. Encode its lexicographic
                // priority ahead of the configured tiers so the existing picker still applies
                // ordinary rank or SWRR inside each group, plus its normal affinity and admission
                // rules. Each distinct (outside the set, tier) key gets its dense rank among
                // them, in key order, read over every member before any is narrowed away.
                let mut tiers = self
                    .tiers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                tiers.clear();
                if let Some(preferred) = &c.prioritize {
                    let outside = |i: usize| !super::hooks::names_index(preferred, i);
                    // Kept ordered and distinct as it is built (the request path sorts
                    // nothing): each new key goes in at its binary-search slot.
                    for (i, m) in members.iter().enumerate() {
                        let key = (outside(i), m.tier);
                        if let Err(slot) = tiers.binary_search(&key) {
                            tiers.insert(slot, key);
                        }
                    }
                }
                kept.extend(
                    members
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| keeps(*i))
                        .filter(|(_, m)| self.grants_member(member_set, m, &needs))
                        .map(|(i, m)| {
                            let mut member = m.clone();
                            if let Some(preferred) = &c.prioritize {
                                let key = (!super::hooks::names_index(preferred, i), m.tier);
                                member.tier = tiers
                                    .binary_search(&key)
                                    .expect("every member's tier was collected")
                                    as u32;
                            }
                            member
                        }),
                );
                Shaped::Kept
            };
            if let Some(wanted) = &c.order {
                let list = shaped.of(members, kept);
                order.extend(
                    wanted
                        .iter()
                        .filter_map(|i| members.get(usize::try_from(*i).ok()?))
                        .map(|m| m.destination)
                        .filter(|id| !narrows || list.iter().any(|m| m.destination == *id)),
                );
            }
            return Ok(shaped);
        }
        let tagged = members
            .iter()
            .enumerate()
            .map(|(i, m)| (i, self.tags_of(m)));
        let narrowing = c.enforce_from(0, &tagged).map_err(|_| ())?;
        if !narrows && members.iter().all(|m| narrowing.admits(self.tags_of(m))) {
            return Ok(Shaped::AsLent);
        }
        kept.extend(
            members
                .iter()
                .filter(|m| {
                    narrowing.admits(self.tags_of(m)) && self.grants_member(member_set, m, &needs)
                })
                .cloned(),
        );
        Ok(Shaped::Kept)
    }
}

impl Shape for EgressFarEnd<'_> {
    fn shape(
        &self,
        member_set: &str,
        members: &[Member],
        primary: bool,
        order: &mut Vec<DestinationId>,
        kept: &mut Vec<Member>,
    ) -> Option<Shaped> {
        self.constrained(member_set, members, primary, order, kept)
            .ok()
    }
}

/// Whether `member` carries a capacity meeting every one of `needs` (none: every member does).
fn meets(needs: &Needs, member: &Member) -> bool {
    needs
        .iter()
        .all(|(name, at_least)| member.carries(name, at_least))
}

fn exhausted(shed: &Shed) -> Pick {
    Pick::Exhausted {
        status: u32::from(shed.status),
        retry_after: shed
            .retry_after_secs
            .map(|s| u32::try_from(s).unwrap_or(u32::MAX)),
        detail: shed.detail,
    }
}

fn shed_pick(shed: &Shed) -> Pick {
    if shed.gate_rejected {
        Pick::Vetoed {
            status: u32::from(shed.status),
            text: shed.detail,
        }
    } else {
        exhausted(shed)
    }
}

fn class_code(class: Option<WireStatusClass>) -> u32 {
    u32::from(match class {
        Some(WireStatusClass::Success) | None => STATUS_SUCCESS,
        Some(WireStatusClass::CallerFault) => STATUS_CALLER_FAULT,
        Some(WireStatusClass::FarEndFault) => STATUS_FAR_END_FAULT,
        Some(WireStatusClass::Other) => STATUS_OTHER,
    })
}

/// `base` joined with `target` into `out` (cleared first): `base` less its trailing `/`s, a web URL's `\`s
/// read as `/`, then `target` as text (each invalid UTF-8 sequence one U+FFFD, as `from_utf8_lossy`).
/// A `target` of `/` alone names the endpoint `base` is: `base` unchanged (its `\`s read as `/`), or `/`
/// when it has no path.
fn join_into(out: &mut String, base: &str, target: &[u8]) {
    out.clear();
    let web_backslashes = base
        .split_once("://")
        .is_some_and(|(scheme, _)| base.contains('\\') && web_scheme(scheme));
    if target == b"/" {
        // The target `/` is the configured endpoint itself (a plane server's `url`): its path is
        // left as written, never given a trailing `/` it does not have. A base with no path at all
        // is the root, `/`.
        if web_backslashes {
            out.extend(base.chars().map(|c| if c == '\\' { '/' } else { c }));
        } else {
            out.push_str(base);
        }
        if let Some((_, rest)) = out.split_once("://") {
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            if rest.as_bytes().get(authority_end) != Some(&b'/') {
                out.insert(out.len() - rest.len() + authority_end, '/');
            }
        }
        return;
    }
    if web_backslashes {
        // The trailing `/`s are trimmed after the `\` became `/`.
        let kept = base.trim_end_matches(['/', '\\']).len();
        out.extend(
            base[..kept]
                .chars()
                .map(|c| if c == '\\' { '/' } else { c }),
        );
    } else {
        out.push_str(base.trim_end_matches('/'));
    }
    push_lossy(out, target);
}

/// The member's own origin joined with the origin-relative `target` (UP_ORIGIN_PATH, plane revision 2; the 2A-sec
/// UP_ORIGIN_PATH ruling) into `out` (cleared first): `base`'s scheme and authority exactly as configured, then
/// `target`. The authority ends at the first `/`, `?`, `#` or `\` after the scheme, so nothing of `base`'s path,
/// query or fragment survives, and `target` (path-absolute, `plane::origin_path_ok`) can name no other scheme,
/// authority or a way out of the path. `false`, and `out` left empty, when `target` is not of that form or `base`
/// is not a web URL with an authority: nothing is sent, so the member's credential never leaves its origin.
fn origin_join_into(out: &mut String, base: &str, target: &[u8]) -> bool {
    out.clear();
    if !busbar_plugin_sdk::plane::origin_path_ok(target) {
        return false;
    }
    let Some((scheme, rest)) = base.split_once("://") else {
        return false;
    };
    let authority = &rest[..rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len())];
    if !web_scheme(scheme) || authority.is_empty() {
        return false;
    }
    out.push_str(scheme);
    out.push_str("://");
    out.push_str(authority);
    push_lossy(out, target);
    true
}

/// `bytes` as text onto `out`: each invalid UTF-8 sequence one U+FFFD, as `from_utf8_lossy` reads it.
fn push_lossy(out: &mut String, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        if !chunk.invalid().is_empty() {
            out.push(char::REPLACEMENT_CHARACTER);
        }
    }
}

/// Whether `scheme` is a web scheme (`UrlFamily::Web`) in any letter case: lowered on the stack (no web
/// scheme is longer than five bytes).
fn web_scheme(scheme: &str) -> bool {
    let mut lower = [0u8; 5];
    let Some(at) = lower.get_mut(..scheme.len()) else {
        return false;
    };
    at.copy_from_slice(scheme.as_bytes());
    at.make_ascii_lowercase();
    std::str::from_utf8(at).is_ok_and(|scheme| {
        busbar_contract::net::UrlFamily::of(scheme) == busbar_contract::net::UrlFamily::Web
    })
}

/// The far end's URL buffer, lent to one attempt and handed back when it is done (as [`Scratch`]).
struct UrlBuf<'a> {
    buf: String,
    home: &'a Mutex<String>,
}

impl<'a> UrlBuf<'a> {
    fn lend(home: &'a Mutex<String>) -> Self {
        let buf = std::mem::take(
            &mut *home
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        UrlBuf { buf, home }
    }
}

impl Drop for UrlBuf<'_> {
    fn drop(&mut self) {
        *self
            .home
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = std::mem::take(&mut self.buf);
    }
}

/// The audit action of an upstream dial the instance's `insecure_transport` does not cover (the connector's own
/// action for a refused Need, TRANSPORT-SECURITY-POLICY §4).
pub(crate) const INSECURE_TRANSPORT_REFUSED: &str = "egress.insecure_transport_refused";

/// `bytes` onto `out` as UTF-8 bytes, read as `from_utf8_lossy` reads it ([`push_lossy`] for a
/// byte name): what `out` holds stays valid UTF-8.
fn push_lossy_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        out.extend_from_slice(chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
    }
}

fn split(url: &str) -> (&str, &str) {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    }
}

struct Scratch<'a> {
    buf: Vec<u8>,
    home: &'a Mutex<Vec<u8>>,
}

impl<'a> Scratch<'a> {
    fn lend(home: &'a Mutex<Vec<u8>>) -> Self {
        let mut buf = std::mem::take(
            &mut *home
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if buf.len() != READ_BYTES {
            buf.clear();
            buf.resize(READ_BYTES, 0);
        }
        Scratch { buf, home }
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        *self
            .home
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = std::mem::take(&mut self.buf);
    }
}

/// Why an attempt ended before any answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoAnswer {
    /// The far end could not be reached, or dropped the connection.
    Connect,
    /// A deadline passed first: the member's own attempt cap, or the walk's.
    Timeout,
    /// The operator's egress proxy failed or refused the tunnel: the member was never reached.
    Proxy,
}

impl NoAnswer {
    fn of(err: ConnError) -> Self {
        if err == ConnError::Timeout {
            Self::Timeout
        } else {
            Self::Connect
        }
    }
}

fn fail_over() -> FarPiece {
    FarPiece {
        fail_over: true,
        last: true,
        ..FarPiece::default()
    }
}

/// C-45: whether a cut that stated close `code` is a failure core detected, which its member is charged: no code, or
/// one a transport states for what it detected itself. A close the far end sent is never one, whatever its code.
const fn member_failed(code: Option<u32>) -> bool {
    matches!(code, None | Some(1002 | 1006))
}

/// Say, at WARN, why `provider`'s credential could not be presented to its upstream `base_url`:
/// once per (provider, cause) change, never per request (a refusal repeats on every request until
/// the configuration changes). The upstream is named by its scheme and host only.
fn warn_credential_refused(provider: &str, base_url: &str, err: ConnError) {
    if !crate::cold::far_end_refusal_changed(provider, err) {
        return;
    }
    if err == ConnError::AuthRefused {
        let (scheme, rest) = base_url.split_once("://").unwrap_or(("", base_url));
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        tracing::warn!(
            provider,
            "{provider}: the credential requires a secure connection; upstream `{scheme}://{host}` \
             is plaintext, so it is not presented (credential_unavailable)"
        );
    } else {
        tracing::warn!(
            provider,
            "{provider}: the provider refused the credential (credential_unavailable)"
        );
    }
}

/// The far end's state lock, held: a plain `MutexGuard`. In tests it also marks this thread as holding a far end's
/// state ([`state_held_here`]), so a test tells an effect ran outside the mutex without a pointer to it (no
/// `unsafe`: owner ruling, SDK-CRATE-DESIGN §10).
struct StateGuard<'a> {
    guard: std::sync::MutexGuard<'a, State>,
    #[cfg(test)]
    _held: HeldMark,
}

impl std::ops::Deref for StateGuard<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.guard
    }
}

impl std::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.guard
    }
}

#[cfg(test)]
std::thread_local! {
    /// How many far-end state guards this thread holds.
    static STATE_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// One held state guard on this thread, counted while it lives (tests only).
#[cfg(test)]
struct HeldMark;

#[cfg(test)]
impl HeldMark {
    fn new() -> Self {
        STATE_HELD.with(|held| held.set(held.get() + 1));
        HeldMark
    }
}

#[cfg(test)]
impl Drop for HeldMark {
    fn drop(&mut self) {
        let _ = STATE_HELD.try_with(|held| held.set(held.get().saturating_sub(1)));
    }
}

/// Whether this thread holds a far end's state lock now (tests only).
#[cfg(test)]
fn state_held_here() -> bool {
    STATE_HELD.with(std::cell::Cell::get) > 0
}

impl EgressFarEnd<'_> {
    fn breaker(&self) -> &dyn Breaker {
        self.breaker.as_ref()
    }

    fn lock(&self) -> StateGuard<'_> {
        StateGuard {
            guard: self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            #[cfg(test)]
            _held: HeldMark::new(),
        }
    }

    fn retiring(&self) -> Retiring<'_, '_> {
        self.lock().retiring += 1;
        Retiring(self)
    }

    fn owns_attempt(&self, attempt: u32, destination: DestinationId) -> bool {
        self.lock()
            .live
            .as_ref()
            .is_some_and(|l| l.record.attempt == attempt && l.member.destination == destination)
    }

    fn settle_attempt(&self, record: &Dispatched) {
        let live = {
            let mut w = self.lock();
            if w.live.as_ref().is_some_and(|l| {
                l.record.attempt == record.attempt && l.member.destination == record.destination
            }) {
                w.live.take()
            } else {
                None
            }
        };
        self.retire(live);
    }

    fn settle(&self) {
        let live = self.lock().live.take();
        self.retire(live);
    }

    fn retire(&self, live: Option<Live>) {
        let _retirement = self.retiring();
        let Some(live) = live else {
            return;
        };
        let mut retirement = Retirement { owner: self, live };
        retirement.finish();
    }

    /// A probe's far end: its own reading of the probe's answer, by the request path's table (`None`
    /// before an answer, and on every far end that is no probe's). The probe service reports it as the
    /// round's one finding where the plane states no reading of that answer.
    pub(crate) fn probe_read(&self) -> Option<Outcome> {
        self.lock().probe_read
    }

    fn settle_read(&self) {
        let live = {
            let mut w = self.lock();
            if w.live.as_ref().is_some_and(|l| l.unjudged.is_some()) {
                return;
            }
            w.live.take()
        };
        self.retire(live);
    }

    fn record_reading(
        &self,
        read: &mut Reading,
        token: &Pass<Route>,
        classified: Classified,
        now: u64,
    ) {
        let hard = matches!(classified.disposition, Disposition::HardDown);
        if !matches!(
            classified.outcome,
            Outcome::Success | Outcome::RecordNothing
        ) {
            tracing::warn!(
                member_set = %read.member_set,
                destination = read.destination.get(),
                outcome = ?classified.outcome,
                "DIAG-B10 a classified reading charges the member's breaker (a sub-threshold bench where the cell benches)"
            );
        }
        if self.breaker().observe_attempt(
            &read.member_set,
            read.destination,
            AttemptOutcome {
                outcome: classified.outcome,
                probe_epoch: read.probe,
                reason: read.reason.as_deref(),
            },
            now,
            token,
        ) {
            // A definitive answer (on busbar's own credential) is a hard-down, named as one.
            if hard {
                self.egress
                    .telemetry
                    .breaker_hard_down(&read.metric_member_set, read.destination);
            } else {
                self.egress
                    .telemetry
                    .breaker_trip(&read.metric_member_set, read.destination);
            }
        }
        if !matches!(classified.outcome, Outcome::RecordNothing) {
            read.probe = None;
        }
    }

    fn record(&self, live: &mut Live, token: &Pass<Route>, classified: Classified, now: u64) {
        let mut read = Reading::take(self, live);
        self.record_reading(&mut read, token, classified, now);
        live.probe = read.probe.take();
    }

    fn release_reading(&self, read: Reading) {
        drop(read);
    }

    /// Record the held reading. Its plane verdict, when the plane classified it, rides IN the held
    /// value ([`Unjudged::plane`]), so the plane's judgement and any settle, retirement or drop that
    /// records the reading first record the same verdict and the same reason. `token`: the plane's
    /// judgement's own pass; `None` = the attempt is settled without one.
    fn record_held(&self, read: &mut Reading, mut held: Unjudged, token: Option<&Pass<Route>>) {
        // A probe's verdict is the plane's (IF §8.6 FB_PROBES): the probe service reports the one finding of the
        // round, so the far end's own reading of the answer is never a second one.
        if self.probe_of.is_some() {
            return;
        }
        let plane = held.plane.take();
        // The plane's verdict, read through the breaker table's owner column: a hard verdict on an attempt that
        // presented the caller's own credential (TGT_CALLER_OWNED) is the caller's own failure, never the
        // member's, so no plane's reading lets one caller bench a member every tenant shares (DESIGN-REFINE
        // section 13).
        let stated = busbar_kernel_breaker::classify::owned_fault(
            plane
                .as_ref()
                .and_then(|verdict| WireFault::from_code(verdict.fault)),
            read.owner,
        );
        // The plane's reason, by value from its verdict: a reading the plane stated no verdict on
        // states no reason.
        read.reason = plane
            .and_then(|verdict| verdict.reason)
            .filter(|_| stated.is_some());
        let classified = match stated {
            Some(fault) => self.breaker().classify(
                read.destination,
                UpstreamStatus {
                    class: held.class,
                    fault: Some(fault),
                    code: held.code,
                    retry_after: held.retry_after,
                },
            ),
            None => held.classified,
        };
        if held.after_success && matches!(classified.outcome, Outcome::Success) {
            return;
        }
        let now = secs_of(self.egress.clock.now());
        let own;
        let token = match token {
            Some(token) => token,
            None => {
                own = Pass::<Route>::mint_bound(&crate::seal::acquire(), read.call);
                &own
            }
        };
        self.record_reading(read, token, classified, now);
        let inside_success =
            held.after_success && matches!(held.class, Some(WireStatusClass::Success));
        let client_fault = matches!(classified.disposition, Disposition::ClientFault);
        if !inside_success && !client_fault {
            self.egress.telemetry.upstream_failure_stated(
                &read.metric_member_set,
                read.destination,
                classified.label,
                read.stated.as_ref(),
            );
        }
    }

    /// The attempt settles with its reading still held: it is recorded with the plane's verdict and
    /// reason when the plane classified it ([`FarEnd::classified`]), else as the transport read it.
    fn record_unjudged(&self, live: &mut Live) {
        let Some(held) = live.unjudged.take() else {
            return;
        };
        let mut read = Reading::take(self, live);
        self.record_held(&mut read, held, None);
        live.probe = read.probe.take();
    }

    fn metric_member_set<'m>(member_set: &'m Text, member: &'m Member) -> &'m Text {
        if member_set.is_empty() {
            &member.name
        } else {
            member_set
        }
    }

    fn admit_taken(&self, taken: Taken, call: CallId) -> Pick {
        let Taken {
            set: member_set,
            member,
            permit,
            probe,
            degraded,
            attempt,
        } = taken;
        self.claim_member(
            member_set,
            member,
            Some(permit),
            probe,
            degraded,
            (attempt, call),
        )
    }

    fn claim_member(
        &self,
        member_set: Text,
        member: Member,
        permit: Option<Permit>,
        probe: Option<u64>,
        degraded: bool,
        (attempt, call): (u32, CallId),
    ) -> Pick {
        let record = Dispatched {
            leg: self.route.leg,
            attempt,
            member_set: member_set.clone(),
            destination: member.destination,
            // The member's name is its lane key (`plane<SEP>member`, as the seat built the
            // member set): the dial names the lane it went to, shared, never copied.
            lane: Some(member.name.clone()),
            unit: self.route.unit,
        };
        // The pick, the dispatch record and the live attempt share the member's, the member set's and
        // the provider's own names: none is copied.
        let name = member.name.clone();
        let picked_member_set = member_set.clone();
        let route = self.egress.routes.get(&member.destination);

        // The attempt's credential form, resolved once, here: its send presents it, and its source says whose
        // credential the attempt presents (the breaker table's owner column, the plane's TGT_CALLER_OWNED).
        let binding = route.and_then(|r| r.auth.as_ref());
        let credential = AttemptCredential::of(binding, member_set.as_str(), &member);
        let owner = credential.owner(binding);
        let provider = route.map(|r| r.provider.clone()).unwrap_or_default();
        let live = Live {
            member_set,
            member,
            permit,
            probe,
            conn: None,
            record,
            degraded,
            credential,
            owner,
            anchor_ms: 0,
            attempt_start_ms: 0,
            attempt_start_us: 0,
            journaled: false,
            answered: false,
            plane_fault: false,
            sent_before_open: false,
            spent: false,
            delivered: false,
            ended: false,
            error_left: None,
            need: None,
            messages: false,
            open_body: false,
            open_left: 0,
            write_closed: false,
            chain: None,
            frame_auth: None,
            unjudged: None,
            failing: None,
            stated: None,
            taken: false,
            kept: false,
            call,
        };
        let old = {
            let mut w = self.lock();
            w.credential_refused = false;
            w.own_fault = false;
            w.connect_required = None;
            w.caller_attempt = None;
            w.caller_carrier = None;
            w.caller_key_refused = false;
            w.unsent = None;
            w.attempts = w.attempts.saturating_add(1);
            w.live.replace(live)
        };
        self.retire(old);
        Pick::Member {
            name,
            member_set: picked_member_set,
            caller_owned: owner == CredentialOwner::Caller,
            provider,
        }
    }

    async fn next_member(&self, token: &Pass<Route>) -> Pick {
        let mut walking = {
            let mut w = self.lock();
            if w.walking || w.retiring != 0 {
                tracing::warn!(
                    walking = w.walking,
                    retiring = w.retiring,
                    "DIAG-B10 walk exhausted before a pick: the far end is already walking or retiring"
                );
                return exhausted(&Shed::internal());
            }
            w.walking = true;
            w.completed = None;
            Walking {
                owner: self,
                walk: w.walk.clone(),
            }
        };

        self.settle();
        let ports = self.egress.ports(self.breaker());
        let at = self.egress.clock.now();
        let probe = {
            let mut w = self.lock();
            if let Some(reason) = w.refused.take() {
                tracing::warn!(
                    reason = reason.as_str(),
                    "DIAG-B10 walk exhausted before a pick: a refusal was held"
                );
                return Pick::Refused(reason);
            }
            // RB2 (ruled 16:32): the upstream or the member's outbound auth refused the caller's own key: the same key
            // at the next member of the set (one provider, one carrier: B1) is the same refusal, so the walk ends
            // here and answers 401 naming the carrier (BUSBAR-4073), one upstream call, never one per member.
            if w.caller_key_refused && w.caller_carrier.is_some() {
                return exhausted(&Shed::empty_set());
            }
            if self.route.once && w.sent && w.local.is_none() {
                tracing::warn!(
                    "DIAG-B10 walk exhausted before a pick: a send-once route has already sent"
                );
                return exhausted(&Shed::empty_set());
            }
            if !walking.walk.ctx().elapsed(at) {
                w.probe.take()
            } else {
                None
            }
        };
        if let Some(member) = probe {
            return self.claim_member(
                self.route.member_set.clone(),
                member,
                None,
                None,
                false,
                (1, token.call()),
            );
        }
        let wait = match walking.walk.next_shaped(
            &ports,
            self.route.affinity,
            Some(self),
            token,
            at,
        ) {
            Step::Take(taken) => return self.admit_taken(taken, token.call()),
            Step::Shed(shed) => {
                tracing::warn!(
                    status = shed.status,
                    detail = shed.detail,
                    retry_after = ?shed.retry_after_secs,
                    gate = shed.gate_rejected,
                    phase = ?walking.walk.walking(),
                    passed_over = ?walking.walk.ctx().excluded_reasons(),
                    wants_stream = self.route.wants_stream,
                    "DIAG-B10 walk exhausted at the pick: the member set's terminal shed (passed_over names each member's breaker/capacity reason)"
                );
                self.passed_over(walking.walk.ctx());
                return shed_pick(&shed);
            }
            Step::Wait(wait) => wait,
        };
        let parked = match walking.walk.park_owned(&ports, wait, token, at) {
            Ok(parked) => parked,
            Err(shed) => {
                tracing::warn!(
                    status = shed.status,
                    detail = shed.detail,
                    passed_over = ?walking.walk.ctx().excluded_reasons(),
                    "DIAG-B10 walk exhausted at the park: no member waits on capacity"
                );
                self.passed_over(walking.walk.ctx());
                return exhausted(&shed);
            }
        };
        walking.publish();
        // The waiter counts in the node's depth for as long as it waits, and out on every exit.
        let queued = self.egress.telemetry.parked(parked.set());
        let waited = parked.wait(&ports).await;
        drop(queued);
        let woke = waited.at();
        match walking.walk.waited(&ports, waited, token, woke) {
            Ok(taken) => self.admit_taken(taken, token.call()),
            Err(shed) => {
                tracing::warn!(
                    status = shed.status,
                    detail = shed.detail,
                    "DIAG-B10 walk exhausted after the wait: no member freed in time"
                );
                exhausted(&shed)
            }
        }
    }

    fn no_answer(
        &self,
        token: &Pass<Route>,
        target: (u32, DestinationId),
        cause: NoAnswer,
        at: Clocked,
    ) -> FarPiece {
        let e = self.egress;
        let _retirement = self.retiring();
        let live =
            {
                let mut w = self.lock();
                if !w.live.as_ref().is_some_and(|l| {
                    !l.answered && (l.record.attempt, l.member.destination) == target
                }) {
                    return fail_over();
                }
                w.live.take()
            };
        if let Some(live) = live {
            let mut retirement = Retirement { owner: self, live };
            let live = &mut retirement.live;
            let now = at.secs;
            if matches!(cause, NoAnswer::Proxy) {
                // The final tunnel failed at the proxy. Earlier dials retain their send evidence.
                // The proxy failure carries no member charge or probe verdict.
                let member_set = Self::metric_member_set(&live.member_set, &live.member);
                e.telemetry.failover(member_set, net::PROXY);
                self.lock().failed = Some(net::PROXY);
                retirement.finish();
                return fail_over();
            }
            let (failure, failover) = match cause {
                NoAnswer::Connect => (disposition::TRANSIENT, net::CONNECT),
                NoAnswer::Timeout if live.member.attempt_timeout_ms.is_some() => {
                    (disposition::ATTEMPT_TIMEOUT, disposition::ATTEMPT_TIMEOUT)
                }
                NoAnswer::Timeout => (disposition::TRANSIENT, net::TIMEOUT),
                // Answered above.
                NoAnswer::Proxy => (disposition::TRANSIENT, net::PROXY),
            };
            // A probe that was never answered is the plane's to report (the probe service reports the unsent
            // probe unhealthy): no second finding from here.
            if self.probe_of.is_none() {
                let outcome = Outcome::Transient { retry_after: None };
                let member_set = Self::metric_member_set(&live.member_set, &live.member);
                let destination = live.member.destination;
                tracing::warn!(
                    member_set = %live.member_set,
                    destination = destination.get(),
                    failover,
                    "DIAG-B10 an unanswered attempt charges the member's breaker a transient failure (a sub-threshold bench where the cell benches)"
                );
                if self.breaker().observe_attempt(
                    &live.member_set,
                    destination,
                    AttemptOutcome {
                        outcome,
                        probe_epoch: live.probe,
                        reason: None,
                    },
                    now,
                    token,
                ) {
                    e.telemetry.breaker_trip(member_set, destination);
                }
                e.telemetry.upstream_failure_stated(
                    member_set,
                    destination,
                    failure,
                    live.stated.as_ref(),
                );
                e.telemetry.failover(member_set, failover);
            }
            live.probe = None;
            self.lock().failed = Some(failover);
            retirement.finish();
        }
        fail_over()
    }

    /// THE NOT-TRUSTED CLASS (OWNER RULING 6): the member's far end presented a key other than the one
    /// its destination is pinned to, or a certificate that does not name the host it was dialled at
    /// (`why`), so not a byte of the request reached it. A possible interception must not look like an
    /// outage, so it is a hard, stated reason and never a transient failure: the member is NOT charged
    /// to the breaker (a trip would turn the next callers' answers into "no upstream" and hide it) and
    /// no transient upstream failure is stated against it. It is put on its own SELF-CLOSING HOLD
    /// (PM decision: `Breaker::hold_untrusted`, at `now`, the breaker's cooldown logic but no fault), so a
    /// wrong certificate costs one handshake per cooldown, not one per request; a re-dial that verifies
    /// lifts it. It is named on one WARN line
    /// [`AUDIT_UPSTREAM_UNTRUSTED`] (`busbar::audit`; the durable record is the connector's BUSBAR-5047
    /// `egress.tls_verification_failed` row, never a second one here), counted on `busbar_upstream_untrusted_total`, and named on the
    /// lane's `/stats` `dead_reason` while the hold stands. The walk moves on (a
    /// member that verifies may still serve). The refusal is counted (`untrusted_refused`), not a walk-wide
    /// mark: the unit is refused not trusted (403, `R_NOT_TRUSTED`) only when every attempt of the walk was
    /// refused so; a walk where another member failed otherwise ends the ordinary 503. The line,
    /// the metric and the failover fire for this member either way.
    fn refuse_untrusted(
        &self,
        why: busbar_contract::conn::Untrusted,
        text: &str,
        now: u64,
    ) -> FarPiece {
        let e = self.egress;
        let _retirement = self.retiring();
        let live = self.lock().live.take();
        if let Some(live) = live {
            let mut retirement = Retirement { owner: self, live };
            let live = &retirement.live;
            let member_set = Self::metric_member_set(&live.member_set, &live.member);
            let destination = live.member.destination;
            // The handshake's words a far end can shape, bounded once for the line and `/stats` alike.
            let text = crate::diagnostics::bounded_words(text);
            tracing::warn!(
                target: "busbar::audit",
                action = AUDIT_UPSTREAM_UNTRUSTED,
                member_set = %member_set,
                member = %live.member.name.as_str(),
                trigger = why.word(),
                detail = %text,
                "an upstream's far end is not the destination configured; nothing was sent to it and the \
                 request is refused as not trusted (a possible interception)"
            );
            // The hold is the member set's cell the walk admitted the member through: its own reason word.
            self.breaker()
                .hold_untrusted(live.member_set.as_str(), destination, now);
            e.telemetry.untrusted(member_set, destination, why, &text);
            e.telemetry.failover(member_set, net::UNTRUSTED);
            {
                let mut w = self.lock();
                w.untrusted_refused = w.untrusted_refused.saturating_add(1);
                w.failed = Some(net::UNTRUSTED);
            }
            // The member's probe, if this attempt held it, is released untried: no verdict either way.
            retirement.finish();
        }
        fail_over()
    }

    /// THE WALK'S EXHAUSTION, read for the not-trusted class (cold: no member was admitted): of the
    /// members its last pick passed over (`ctx.excluded_reasons`), those held out as not trusted
    /// (`Breaker::held_untrusted`) and the rest. The hold is put under the member set the member was
    /// taken from (`refuse_untrusted`), and a walk that spills (`on_exhausted: fallback`) picks last in
    /// another member set than the request's own, so the hold is read under every member set the walk
    /// routed through (the request's own and each it spilled into), never the request's alone
    /// (UNTRUSTED-HOLD-SET: a per-set rule is not a per-walk rule). A walk whose every member is held
    /// so, or was refused so when dialled, is refused not trusted ([`FarEnd::untrusted`]), never the
    /// 503 an open breaker would give.
    #[cold]
    fn passed_over(&self, ctx: &busbar_kernel_egress::RequestCtx) {
        let own = self.route.member_set.as_str();
        let breaker = self.breaker();
        let reasons = ctx.excluded_reasons();
        let held = reasons
            .iter()
            .filter(|(destination, why)| {
                matches!(why, Unavailable::BreakerOpen { .. })
                    && (breaker.held_untrusted(own, *destination)
                        || self.egress.member_sets.iter().any(|(name, set)| {
                            name.as_str() != own
                                && ctx.is_set_visited(name.as_str())
                                && breaker.held_untrusted(set.name.as_str(), *destination)
                        }))
            })
            .count();
        let mut w = self.lock();
        w.untrusted_held = u32::try_from(held).unwrap_or(u32::MAX);
        w.passed_over = u32::try_from(reasons.len().saturating_sub(held)).unwrap_or(u32::MAX);
    }

    /// THE HOST'S OWN OUTBOUND FRAMER FAULT before any answer (`cause` names `CAUSE_FRAMER`,
    /// `outbound`): the host could not render the request, so no member can cure it and none is
    /// to blame. The attempt settles WITHOUT a breaker charge or a stated upstream failure, the
    /// walk is refused as internal (500, no Retry-After, no fail-over: every member would meet the
    /// same framer), the unit is audited `Internal`, and one diagnostic explains it.
    fn local_fault(&self, _token: &Pass<Route>, cause: &ConnCause) -> FarPiece {
        {
            // One lock: the diagnostic names the live attempt by borrow, then the refusal is set.
            let mut w = self.lock();
            let (member_set, member) = w.live.as_ref().map_or(("", ""), |live| {
                (
                    Self::metric_member_set(&live.member_set, &live.member),
                    live.member.name.as_str(),
                )
            });
            tracing::error!(
                diag = %crate::diagnostics::EGRESS_LOCAL_FRAMER_FAILED.banner(),
                member_set = %member_set,
                member = %member,
                error = %cause.text,
                "the host's own framer could not render the request for the upstream; refused as an \
                 internal error and not charged to the member"
            );
            w.local = Some(RefusalCode::Internal);
            if w.walking {
                w.walk_refusal = Some(Shed::internal());
            } else {
                w.walk.refuse(Shed::internal());
            }
        }
        self.settle();
        fail_over()
    }

    /// The attempt's cap at `now` (the egress clock's milliseconds, the op step's one reading).
    fn attempt_cap(&self, now: u128) -> u64 {
        let w = self.lock();
        let remaining = w.walk.ctx().remaining_ms(now);
        w.live
            .as_ref()
            .map_or(remaining, |live| self.before_answer(live, now, remaining))
    }

    /// How long `live` may wait at `now` for its first answer: its head wait (the attempt cap,
    /// never past the walk's `remaining`) and, for a streamed send, never past what the stream
    /// ceiling leaves of the attempt. The ceiling bounds the whole streamed send, the wait for its
    /// first header included, so a silent far end holds its place and socket for the ceiling.
    fn before_answer(&self, live: &Live, now: u128, remaining: u64) -> u64 {
        let head = live.head_wait(now, remaining);
        if !self.route.wants_stream {
            return head;
        }
        let ceiling = self.egress.send_ceiling_secs().max(1).saturating_mul(1000);
        let spent = u64::try_from(now.saturating_sub(live.attempt_start_ms)).unwrap_or(u64::MAX);
        head.min(ceiling.saturating_sub(spent))
    }

    async fn native_credential(
        &self,
        binding: &crate::auth_bindings::native::NativeBinding,
        request: &OutboundRequest,
        url: &str,
        scope: Option<&[u8]>,
        defaults: &[(Vec<u8>, Vec<u8>)],
        owned: &[Box<str>],
        now: Dialing,
    ) -> Result<
        crate::auth_bindings::native::NativeCredential,
        crate::auth_bindings::native::CredentialRefusal,
    > {
        // The head the binding is lent: the request's lines and the transport's defaults, read in place.
        let head = crate::auth::upstream_binding::UpstreamHead {
            plane: request.fields.as_slice(),
            defaults,
            owned,
        };
        let invalid = || busbar_ports::PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_POLICY,
            text: "native outbound input is invalid".into(),
            error: None,
        };
        // An open body is not known when the head is signed: a style that signs over the body is refused (core
        // never signs over part of a body), and no other style is handed a body hash.
        if request.open_body && binding.needs_body_hash() && !binding.framed() {
            tracing::warn!(
                "the member's outbound auth style signs the request body, which is open; the attempt is not sent"
            );
            return Err(busbar_ports::PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_POLICY,
                text: "an outbound style that signs the body cannot sign an open request body"
                    .into(),
                error: None,
            }
            .into());
        }
        let method = std::str::from_utf8(&request.verb).map_err(|_| invalid())?;
        let scope = if binding.scoped() {
            scope
                .map(std::str::from_utf8)
                .transpose()
                .map_err(|_| invalid())?
        } else {
            None
        };
        let input = busbar_ports::auth::UpstreamIn {
            method,
            url,
            headers: busbar_ports::auth::Head::Lent(&head),
            body_sha256: (binding.needs_body_hash()
                && !request.open_body
                && request.need != RIDE_MESSAGES)
                .then(|| busbar_contract::crypto::sha256(&request.body)),
            caller_cred: &[],
            scope,
            caller_grant: None,
            min_valid_s: 0,
            framed: binding.framed() && (request.open_body || request.need == RIDE_MESSAGES),
        };
        binding
            .credential(
                busbar_ports::CallCx {
                    deadline: now.at + Duration::from_millis(self.attempt_cap(now.millis)),
                    request_id: self.route.unit.get(),
                    stack: Default::default(),
                    mono_ns: now.mono_ns,
                    ledger: busbar_ports::ledger::LedgerKey::unit(self.route.unit.get()),
                },
                &input,
                // The walk's held carrier line, which a Caller-source binding reads its key from (the one
                // resolution point); none on a walk of a set with no Caller-source member, a probe, an operator
                // egress.
                self.route.admitted.as_ref(),
            )
            .await
    }

    /// RB2: a Caller-source attempt refused for the caller's own key on `field` (`refused`: the key was refused by
    /// the upstream or the member's outbound auth; else none was presented), on the walk of `set` served by
    /// `provider`: counted always and audited at most once per set per minute by that set's own latch, under the
    /// unit's verified principal (anonymous when none).
    fn caller_refused(&self, set: &str, provider: &str, field: &str, refused: bool) {
        let principal = self
            .route
            .subject
            .as_deref()
            .unwrap_or(crate::auth::native_chain::ANONYMOUS);
        crate::cold::far_end::caller_credential_refused(
            // The set's own latch: assembly refuses a seat holding a Caller-source set with no route
            // (`Egress::caller_routes_cover`, RC2), so there is no fallback latch.
            self.egress
                .caller_fields
                .as_deref()
                .and_then(|routes| routes.refusals(set)),
            set,
            provider,
            field,
            refused,
            principal,
            self.egress.clock.now().mono_ns,
        );
    }

    /// A caller-mode member's credential for this attempt: the walk's verified subject's own grant,
    /// presented through the upstream's auth instance ([`crate::connections::SeatGrants::present`]). The
    /// request's lines and the transport's defaults are lent as a native binding's are.
    async fn caller_credential(
        &self,
        binding: &crate::auth_bindings::native::CallerRouteBinding,
        request: &OutboundRequest,
        url: &str,
        scope: Option<&[u8]>,
        defaults: &[(Vec<u8>, Vec<u8>)],
        owned: &[Box<str>],
        now: Dialing,
    ) -> crate::connections::CallerPresented {
        let head = crate::auth::upstream_binding::UpstreamHead {
            plane: request.fields.as_slice(),
            defaults,
            owned,
        };
        let (Ok(method), Ok(scope)) = (
            std::str::from_utf8(&request.verb),
            scope.map(std::str::from_utf8).transpose(),
        ) else {
            return crate::connections::CallerPresented::Failed;
        };
        let input = busbar_ports::auth::UpstreamIn {
            method,
            url,
            headers: busbar_ports::auth::Head::Lent(&head),
            // An open body is not known when the head is signed: no body hash is handed over for it.
            body_sha256: (!request.open_body)
                .then(|| busbar_contract::crypto::sha256(&request.body)),
            caller_cred: &[],
            scope,
            caller_grant: None,
            min_valid_s: 0,
            framed: false,
        };
        binding
            .grants
            .present(
                busbar_ports::CallCx {
                    deadline: now.at + Duration::from_millis(self.attempt_cap(now.millis)),
                    request_id: self.route.unit.get(),
                    stack: Default::default(),
                    mono_ns: now.mono_ns,
                    ledger: busbar_ports::ledger::LedgerKey::unit(self.route.unit.get()),
                },
                self.route.subject.as_deref(),
                &binding.upstream,
                &input,
            )
            .await
    }

    async fn auth_fields(
        &self,
        binding: &ConfiguredAuthBinding,
        handle: u64,
        request: &OutboundRequest,
        url: &str,
        extensions: &[u8],
        defaults: &[(Vec<u8>, Vec<u8>)],
        now: Dialing,
    ) -> Option<Vec<AuthField>> {
        let (authority, path_query) = split(url);
        let (path, query) = match path_query.split_once('?') {
            Some((p, q)) => (p, Some(q.as_bytes())),
            None => (path_query, None),
        };

        let point = if binding.points.has(AuthPoint::HeadBody) {
            AuthPoint::HeadBody
        } else {
            AuthPoint::Head
        };
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::AuthFieldsCopy);
        // Every byte is lent from the request the framer will send: none is copied for the call.
        let (headers, defaults) = if binding.style_flags & STYLE_NEEDS_HEADERS != 0 {
            (&request.fields[..], defaults)
        } else {
            (&[][..], &[][..])
        };
        let facts = FieldsRequest {
            point,
            body: (point == AuthPoint::HeadBody).then_some(&request.body[..]),
            method: &request.verb,
            authority,
            path: path.as_bytes(),
            query,
            timestamp: now.secs,
            headers,
            defaults,
            // A configured binding presents its own credential only: no caller credential is ever lent
            // to it (a caller's key reaches an upstream only through a Caller source's native binding).
            extensions,
            ..FieldsRequest::default()
        };
        let answer = match binding.auth.fields_now(handle, &facts) {
            Some(answer) => answer,

            None => tokio::time::timeout(
                Duration::from_millis(self.attempt_cap(now.millis)),
                binding.auth.fields(handle, &facts, 0),
            )
            .await
            .unwrap_or(Fields::Failed),
        };
        match answer {
            Fields::Ready(fields) => Some(fields),
            Fields::Refused | Fields::Failed => None,
        }
    }

    async fn send_attempt(&self, token: &Pass<Route>, mut request: OutboundRequest) -> bool {
        let e = self.egress;

        busbar_kernel_egress::upstream::strip_re_derived(&mut request.fields);

        // The exchange's own facts ride as the request's members. A plane may still write the old
        // interface's marker fields in its head (a scope, a waiver, a dial pin, which has no other
        // form): each is taken out of the head here, its value moved out, not copied, and the rest
        // kept in order. A scope field in the head is read before the exchange's own scope.
        let mut scope = None;
        let mut waived = request.no_member_auth;
        let mut pin = None;
        let mut kept = 0;
        for at in 0..request.fields.len() {
            let (name, value) = &mut request.fields[at];
            if busbar_contract::auth_calls::codes::is_scope_field(name) {
                if scope.is_none() {
                    scope = Some(std::mem::take(value));
                }
            } else if busbar_contract::auth_calls::codes::is_no_member_auth_field(name) {
                waived = true;
            } else if busbar_contract::conn::codes::is_within_field(name) {
                pin = Some(std::mem::take(value));
            } else if !busbar_contract::conn::is_sealed_query_field(name) {
                request.fields.swap(kept, at);
                kept += 1;
            }
        }
        request.fields.truncate(kept);
        let scope = scope.or_else(|| request.scope.take());
        let extensions = busbar_contract::auth_calls::codes::scope_extensions(scope.as_deref());

        let live = {
            let w = self.lock();
            w.live.as_ref().map(|live| {
                (
                    live.member.destination,
                    live.member_set.clone(),
                    live.record.clone(),
                    live.credential.clone(),
                )
            })
        };
        let Some((destination, selected_set, record, credential)) = live else {
            self.lock().unsent = Some(RefusalCode::UnsentNoAttempt);
            return false;
        };
        let Some(route) = e.routes.get(&destination) else {
            self.lock().unsent = Some(RefusalCode::UnsentNoRoute);
            return false;
        };
        // A request that rides the member's message transport names no need of its own: it is the member's
        // need whose transport spells the base URL `ws://` or `wss://`. A member with none bound is not sent
        // to (the walk moves on; the caller of an upgrade is answered before any 101).
        use busbar_plugin_sdk::plane::CARRIER_DEFAULT;
        use busbar_ports::plane::core_carrier;
        let (ride_named, carrier) = match request.need {
            RIDE_MESSAGES => (route.message_ride(), CARRIER_DEFAULT),
            RIDE_FRAMED_MESSAGES => (Some(0), core_carrier::FRAMED_MESSAGES),
            need => (Some(need), CARRIER_DEFAULT),
        };
        let rides_messages = request.need == RIDE_MESSAGES;
        let Some((need, base_url)) = ride_named
            .and_then(|named| route.ride(named))
            .map(|r| (r.need, r.base_url))
        else {
            self.lock().unsent = Some(RefusalCode::UnsentNeedUnbound);
            self.settle_attempt(&record);
            return false;
        };

        // An origin-relative target (UP_ORIGIN_PATH) is a path only in its one form (the UP_ORIGIN_PATH ruling).
        let path = if request.origin_path {
            busbar_plugin_sdk::plane::origin_path_ok(&request.target)
        } else {
            request.target.starts_with(b"/")
        };

        let named = request
            .fields
            .iter()
            .all(|(n, _)| busbar_contract::header::is_header_name_token(n));
        let journal = path && named && self.probe_of.is_none();
        let unrecorded = journal && e.journal.dispatched(&record).is_err();
        {
            let mut w = self.lock();
            let Some(live) = w.live.as_mut().filter(|l| {
                (l.record.attempt, l.member.destination) == (record.attempt, destination)
            }) else {
                drop(w);
                if journal && !unrecorded {
                    e.journal.abandoned(&record);
                }
                return false;
            };
            live.journaled = journal && !unrecorded;
            if !path || !named || unrecorded {
                live.answered = true;
                w.unsent = Some(if !path {
                    RefusalCode::UnsentTargetNotPath
                } else if !named {
                    RefusalCode::UnsentFieldName
                } else {
                    RefusalCode::UnsentUnrecorded
                });
                if unrecorded {
                    if w.walking {
                        w.walk_refusal = Some(Shed::internal());
                    } else {
                        w.walk.refuse(Shed::internal());
                    }
                }
                drop(w);
                self.settle_attempt(&record);
                return false;
            }
        }

        let Some(within) = pin
            .as_deref()
            .map_or_else(|| Some(Vec::new()), busbar_contract::conn::codes::within_of)
        else {
            self.lock().unsent = Some(RefusalCode::UnsentOpenRefused);
            self.settle_attempt(&record);
            return false;
        };
        let mut url_buf = UrlBuf::lend(&self.url);
        // An origin-relative target goes to the member's own origin and nowhere else (the UP_ORIGIN_PATH ruling):
        // the dial below, its acceptance and the member's credential are all judged on that one origin.
        let joined = if request.origin_path {
            origin_join_into(&mut url_buf.buf, base_url, &request.target)
        } else {
            join_into(&mut url_buf.buf, base_url, &request.target);
            true
        };
        if !joined {
            self.lock().unsent = Some(RefusalCode::UnsentTargetNotPath);
            self.settle_attempt(&record);
            return false;
        }
        let url = url_buf.buf.as_str();
        // The dial is judged by its own connection's acceptance (the member's route), else its plane section's
        // (the unit's): one connection's acceptance never reaches another connection's dial.
        if !dial_admitted(route.accept.unwrap_or(self.route.accept), url) {
            let destination = split(url).0.rsplit('@').next().unwrap_or_default();
            // TRANSPORT-SECURITY-POLICY §4 "Visibility": every refusal is an audit row, as the connector writes
            // for a Need (`dest:<host>:<instance>`). The member set named is the one the member was taken
            // from, the fallback's on a spill (UNTRUSTED-HOLD-SET: a per-set rule follows the fallback), and
            // the line names the same resource the row is written under.
            let resource = crate::cold::far_end::insecure_dial_resource(destination, &selected_set);
            crate::audit_ring::AUDIT.record_by(
                INSECURE_TRANSPORT_REFUSED,
                &resource,
                crate::audit_ring::OUTCOME_REJECTED,
                "system",
            );
            tracing::warn!(
                action = INSECURE_TRANSPORT_REFUSED,
                destination,
                resource = %resource,
                "an upstream dial was refused: no insecure_transport acceptance covers it"
            );
            self.lock().unsent = Some(RefusalCode::UnsentOpenRefused);
            self.settle_attempt(&record);
            return false;
        }

        // The dial step's one reading: its cap, its credential's time and the auth calls' deadlines.
        let now = dialing(&e.clock);
        {
            let mut w = self.lock();
            let Some(live) = w.live.as_mut().filter(|l| {
                l.record.attempt == record.attempt && l.member.destination == destination
            }) else {
                return false;
            };
            live.attempt_start_ms = now.millis;
            live.attempt_start_us = u128::from(now.mono_ns / 1_000);
        }
        let head_ms = self.attempt_cap(now.millis);
        if head_ms == 0 {
            self.no_answer(
                token,
                (record.attempt, destination),
                NoAnswer::Timeout,
                clocked(&e.clock),
            );
            return false;
        }
        let (located, carried) = match e.conns.locate_head(e.caller, need, url, head_ms, carrier) {
            Ok(located) => located,
            Err(error) => {
                tracing::warn!(?error, "the upstream connection head could not be located");
                self.lock().unsent = Some(RefusalCode::UnsentOpenRefused);
                self.settle_attempt(&record);
                return false;
            }
        };
        // A caller-mode member presents the verified caller's own connection grant below
        // (`caller_credential`, `SeatGrants::present`). Any other route that requires a connection
        // has nothing core may present for it, and a shared configured credential is never a
        // fallback: such a unit is refused before the dial (fail closed).
        let caller_mode = matches!(&route.auth, Some(AuthBinding::Caller(_)));
        let bound = (route.connection_required && !caller_mode) || self.route.connection_required;
        if bound
            && matches!(&credential,
                AttemptCredential::Native(crate::auth_bindings::native::SelectedCredential::Required(binding))
                    if binding.framed())
        {
            tracing::warn!(provider = %route.provider, "a frame member cannot serve a route that requires a connection");
            self.lock().unsent = Some(RefusalCode::UnsentAuthFailed);
            self.settle_attempt(&record);
            return false;
        }
        if bound {
            tracing::warn!(provider = %route.provider, "a route requires a connection and the unit holds none: refused, no shared credential is used");
            self.lock().refused = Some(ReasonCode::CredentialUnavailable);
            self.settle_attempt(&record);
            return false;
        }
        // A configured binding's answer list is taken over as it is.
        let mut auth = smallvec::SmallVec::<[AuthField; 1]>::new();
        if request.open_body {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per upstream attempt: the sweep runs over the outbound head the plane wrote (a plane answer already held under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), only for an open body; the copies are a fixed accept-encoding pair and one fixed sealed-query name per configured query credential"
                )
            )]
            request
                .fields
                .retain(|(name, _)| !name.eq_ignore_ascii_case(CONTENT_LENGTH));
        }
        let opening: &[u8] = if request.text {
            &[][..]
        } else {
            &request.body[..]
        };
        // HTTP needs an explicit identity offer because an absent field allows any coding.
        let http = crate::config_validate::schemes::dial_scheme_of_url(url)
            .is_ok_and(|scheme| scheme.carrier(carrier) == Ok(core_carrier::HTTP));
        if http {
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "once per upstream attempt: the sweep runs over the outbound head the plane wrote (a plane answer already held under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), only for an open body; the copies are a fixed accept-encoding pair and one fixed sealed-query name per configured query credential"
                )
            )]
            request.fields.push((
                ACCEPT_ENCODING.as_bytes().to_vec(),
                IDENTITY_CODING.to_vec(),
            ));
        }
        let defaults = busbar_contract::conn::HeadDefaults::completing_lines(
            &located.lines,
            located.states_length && !request.open_body,
            |name| {
                (request.open_body && name.eq_ignore_ascii_case(CONTENT_LENGTH))
                    || request
                        .fields
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case(name))
            },
            opening.len(),
        );

        if let Some(AuthBinding::Configured(binding)) = route.auth.as_ref().filter(|_| !waived) {
            let handle = match &binding.per_request {
                Some(per) => per.handle_now(),
                None => Some(binding.handle),
            };
            let Some(handle) = handle else {
                self.lock().refused = Some(ReasonCode::CredentialUnavailable);
                self.settle_attempt(&record);
                return false;
            };
            match self
                .auth_fields(binding, handle, &request, url, &extensions, &defaults, now)
                .await
            {
                Some(fields) => auth = smallvec::SmallVec::from_vec(fields),
                None => {
                    {
                        let mut w = self.lock();
                        w.unsent = Some(RefusalCode::UnsentAuthFailed);
                        w.credential_refused = true;
                    }
                    self.settle_attempt(&record);
                    return false;
                }
            }
        }
        let mut native = None;
        let mut frame_auth = None;
        if let Some(AuthBinding::Native(_)) = route.auth.as_ref() {
            // The row the attempt selected when it was claimed (never selected again for it).
            let result: Result<
                Option<crate::auth_bindings::native::NativeCredential>,
                crate::auth_bindings::native::CredentialRefusal,
            > = match &credential {
                AttemptCredential::Native(
                    crate::auth_bindings::native::SelectedCredential::None,
                ) => Ok(None),
                AttemptCredential::Native(
                    crate::auth_bindings::native::SelectedCredential::Required(binding),
                ) if waived && !binding.framed() => Ok(None),
                AttemptCredential::Native(
                    crate::auth_bindings::native::SelectedCredential::Required(binding),
                ) => {
                    if binding.framed() && ((!rides_messages && !request.open_body) || waived) {
                        tracing::warn!(provider = %route.provider, "a frame credential requires a held exchange and cannot be waived");
                        Err(busbar_ports::PortError::Refused {
                            code: busbar_plugin_sdk::fail::refused::R_POLICY,
                            text: "frame credential requires a held exchange".into(),
                            error: None,
                        }
                        .into())
                    } else {
                        if binding.framed() {
                            frame_auth = Some(Arc::clone(binding));
                        }
                        self.native_credential(
                            binding,
                            &request,
                            url,
                            scope.as_deref(),
                            &defaults,
                            &located.owned,
                            now,
                        )
                        .await
                        .map(Some)
                    }
                }
                // The native bindings hold no row for this attempt (or it was claimed off a native route).
                AttemptCredential::Unselected | AttemptCredential::Route => {
                    Err(busbar_ports::PortError::Refused {
                        code: busbar_plugin_sdk::fail::refused::R_POLICY,
                        text: "native outbound credential unavailable".into(),
                        error: None,
                    }
                    .into())
                }
            };
            match result {
                Ok(value) => native = value,
                Err(error) => {
                    // A Caller-source attempt refused for the caller's own key (rule 7), its cause as the resolution
                    // point stated it: no key on the carrier, or the key on it refused by the member's outbound
                    // auth. The walk ends 401 naming the carrier, with no Retry-After and nothing charged. Either
                    // cause is counted always and audited rate-limited, under the set the attempt walked, by that
                    // route's own latch (P4, RB2).
                    let caller = credential.caller_refusal(&error);
                    if let Some((field, refused)) = caller {
                        self.caller_refused(&selected_set, &route.provider, field, refused);
                    }
                    let mut walk = self.lock();
                    walk.unsent = Some(RefusalCode::UnsentAuthFailed);
                    walk.credential_refused = true;
                    walk.caller_carrier = caller.map(|(field, _)| Box::from(field));
                    walk.caller_key_refused = caller.is_some_and(|(_, refused)| refused);
                    drop(walk);
                    self.settle_attempt(&record);
                    return false;
                }
            }
        }
        if let Some(AuthBinding::Caller(binding)) = route.auth.as_ref() {
            // The caller's own grant, or nothing: never a waived (bare) exchange, never a relayed
            // caller credential in its place.
            if waived {
                self.lock().refused = Some(ReasonCode::CredentialUnavailable);
                self.settle_attempt(&record);
                return false;
            }
            use crate::connections::CallerPresented;
            match self
                .caller_credential(
                    binding,
                    &request,
                    url,
                    scope.as_deref(),
                    &defaults,
                    &located.owned,
                    now,
                )
                .await
            {
                CallerPresented::Credential(answer)
                    if !answer.headers.is_empty() || !answer.query.is_empty() =>
                {
                    native = Some(crate::auth_bindings::native::NativeCredential::Direct(
                        answer,
                    ));
                    self.lock().caller_attempt = Some((binding.clone(), true));
                }
                // IF §12.12 C1: a STYLE_CHALLENGE member and a caller with no grant: one uncredentialed first
                // contact, nothing presented. The member's challenge (F_MEMBER_REFUSAL) then sends the caller to
                // connect with it; a member that serves it unchallenged serves it anonymously, and the unit's
                // summary says so (`credential=none-unchallenged`).
                CallerPresented::Uncredentialed => {
                    self.lock().caller_attempt = Some((binding.clone(), false));
                }
                CallerPresented::ConnectRequired(minted) => {
                    let mut walk = self.lock();
                    walk.refused = Some(ReasonCode::CredentialUnavailable);
                    walk.credential_refused = true;
                    walk.connect_required = Some(minted.unwrap_or_default());
                    drop(walk);
                    self.settle_attempt(&record);
                    return false;
                }
                CallerPresented::Credential(_) | CallerPresented::Failed => {
                    let mut walk = self.lock();
                    walk.unsent = Some(RefusalCode::UnsentAuthFailed);
                    walk.credential_refused = true;
                    drop(walk);
                    self.settle_attempt(&record);
                    return false;
                }
            }
        }
        if !self.owns_attempt(record.attempt, destination) {
            return false;
        }

        if http {
            let native_coding = native
                .iter()
                .flat_map(|credential| &credential.answer().headers)
                .filter(|(name, _)| name.eq_ignore_ascii_case(ACCEPT_ENCODING))
                .map(|(_, value)| value.as_slice());
            let legacy_coding = auth
                .iter()
                .filter(|field| {
                    !field.query && field.name.eq_ignore_ascii_case(ACCEPT_ENCODING.as_bytes())
                })
                .map(|field| field.value.expose(&crate::seal::lend()).as_slice());
            let mut coding = native_coding.chain(legacy_coding);
            // Usual auth precedence preserves one identical field under credential custody.
            // Refuse a conflicting answer before open so the request agrees with what was signed.
            if coding.next().is_some_and(|value| value != IDENTITY_CODING)
                || coding.next().is_some()
            {
                let mut walk = self.lock();
                walk.unsent = Some(RefusalCode::UnsentAuthFailed);
                walk.credential_refused = true;
                drop(walk);
                self.settle_attempt(&record);
                return false;
            }
        }

        if let Some(binding) = frame_auth {
            let seed = match native.as_mut() {
                Some(crate::auth_bindings::native::NativeCredential::Direct(answer)) => {
                    answer.chain_seed.take()
                }
                _ => None,
            };
            let Some(seed) =
                seed.filter(|seed| busbar_ports::codec::auth::CHAIN_STATE.contains(&seed.len()))
            else {
                self.lock().unsent = Some(RefusalCode::UnsentAuthFailed);
                self.settle_attempt(&record);
                return false;
            };
            {
                let mut w = self.lock();
                let Some(live) = w.live.as_mut() else {
                    return false;
                };
                live.chain = Some(seed);
                live.frame_auth = Some(binding);
            }
            if !request.body.is_empty() {
                let deadline = now.at + Duration::from_millis(self.attempt_cap(now.millis));
                let mut guard = FrameWrite {
                    far: self,
                    attempt: record.attempt,
                    destination,
                    complete: false,
                };
                let framed = self.encode_frame(&request.body, false, now, deadline).await;
                let Some(bytes) = framed else {
                    self.lock().unsent = Some(RefusalCode::UnsentAuthFailed);
                    return false;
                };
                request.body = bytes;
                request.text = false;
                guard.complete = true;
            }
        }

        let native_requires_secure = native
            .as_ref()
            .is_some_and(|fields| fields.require_secure());
        let native_names = native
            .as_ref()
            .map(|fields| fields.sealed_names())
            .unwrap_or_default();
        let native_selected = matches!(
            &route.auth,
            Some(AuthBinding::Native(_) | AuthBinding::Caller(_))
        );
        let (_, path) = split(url);

        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::OutboundHead);
        let mut head = busbar_contract::conn::OwnedHead::with_capacity(
            request.fields.len() + auth.len() + defaults.len(),
        );

        if let Some(fields) = native {
            fields.append_to(&mut head);
        }
        // Each header credential MOVES out of its custody into the head (the same allocation, never
        // a copy): from here `auth` is read only for its names, query fields and flags. Its name is
        // written straight into the head's own slot, read as `from_utf8_lossy` reads it.
        for f in auth.iter_mut().filter(|f| !f.query) {
            let (name, value) = head.push_slot();
            name.reserve(f.name.len());
            push_lossy(name, &f.name);
            *value = std::mem::take(&mut f.value).into_exposed(&crate::seal::lend());
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per upstream attempt: the sweep runs over the outbound head the plane wrote (a plane answer already held under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room)), only for an open body; the copies are a fixed accept-encoding pair and one fixed sealed-query name per configured query credential"
            )
        )]
        head.extend(auth.iter().filter(|f| f.query).map(|f| {
            (
                busbar_contract::conn::SEALED_QUERY_FIELD.to_owned(),
                f.query_pair(&crate::seal::lend())
                    .into_exposed(&crate::seal::lend()),
            )
        }));

        // The request's fields and the transport's defaults are not read again: each kept field
        // moves into the head, its name and value as they are, with no copy.
        head.extend(
            std::mem::take(&mut request.fields)
                .into_iter()
                .filter(|(n, _)| {
                    !auth
                        .iter()
                        .any(|f| !f.query && f.name.eq_ignore_ascii_case(n))
                        && !native_names
                            .iter()
                            .any(|name| name.as_bytes().eq_ignore_ascii_case(n))
                })
                .filter(|(n, _)| {
                    !native_selected
                        || !std::str::from_utf8(n).is_ok_and(|name| {
                            crate::auth::upstream_binding::framer_owned(&located.owned, name)
                        })
                })
                .filter(|(n, _)| !busbar_contract::conn::is_sealed_fields_field(n))
                // Every name passed the header-token check above, so it is ASCII: never skipped.
                .filter_map(|(n, v)| String::from_utf8(n).ok().map(|n| (n, v))),
        );

        // A transport default's name: its own bytes, moved, when they are UTF-8 (a framer's lines
        // always are); otherwise read with replacement straight into the head's own slot.
        let kept_defaults = defaults.into_iter().filter(|(n, _)| {
            !n.eq_ignore_ascii_case(CONTENT_LENGTH)
                && (!native_selected
                    || !std::str::from_utf8(n).is_ok_and(|name| {
                        crate::auth::upstream_binding::framer_owned(&located.owned, name)
                    }))
                && !auth
                    .iter()
                    .any(|f| !f.query && f.name.eq_ignore_ascii_case(n))
                && !native_names
                    .iter()
                    .any(|name| name.as_bytes().eq_ignore_ascii_case(n))
        });
        for (n, v) in kept_defaults {
            match String::from_utf8(n) {
                Ok(name) => head.push(name, v),
                Err(e) => {
                    let (name, value) = head.push_slot();
                    name.reserve(e.as_bytes().len());
                    push_lossy(name, e.as_bytes());
                    *value = v;
                }
            }
        }

        // The sealed-fields line, written straight into its value in the head's own slot: the
        // credential's own names (lower-cased), then the native credential's, comma-joined. The
        // slot is opened by the first name; the name iterator (its closures) ends with the loop, so
        // the send future never holds it across an await.
        let auth_names = auth
            .iter()
            .filter(|f| !f.query)
            .map(|f| String::from_utf8_lossy(&f.name));
        let native_sealed = native_names
            .iter()
            .map(|n| std::borrow::Cow::Borrowed(n.as_str()));
        let mut sealed: Option<&mut Vec<u8>> = None;
        for name in auth_names.chain(native_sealed) {
            let line = match sealed.take() {
                Some(line) => {
                    line.push(b',');
                    line
                }
                None => {
                    let (field, line) = head.push_slot();
                    field.push_str(busbar_contract::conn::SEALED_FIELDS_FIELD);
                    line
                }
            };
            line.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
            sealed = Some(line);
        }
        let require_secure = auth.iter().any(|f| f.require_secure) || native_requires_secure;
        drop(auth);
        // The send step resumes here, after the auth calls: one fresh reading for its cap and its anchors.
        let at = clocked(&e.clock);
        let cap_ms = self.attempt_cap(at.micros / 1000);
        if cap_ms == 0 {
            if self.owns_attempt(record.attempt, destination) {
                self.no_answer(token, (record.attempt, destination), NoAnswer::Timeout, at);
            }
            return false;
        }
        let (member_set, stated, degraded) = {
            let w = self.lock();
            w.live.as_ref().map_or_else(Default::default, |l| {
                (
                    Self::metric_member_set(&l.member_set, &l.member).clone(),
                    l.stated.clone(),
                    l.degraded,
                )
            })
        };

        if self.probe_of.is_none() && !degraded {
            e.telemetry
                .upstream_attempt_stated(&member_set, destination, stated.as_ref());
        }
        if !self.owns_attempt(record.attempt, destination) {
            return false;
        }

        // An open body's writes before its head (the opening, then the `upstream` answer's queued messages)
        // are bounded by the request body limit: an opening past it is not sent.
        let open_left = e.request_body_max.checked_sub(request.body.len());
        if request.open_body && open_left.is_none() {
            tracing::warn!(
                "an open request body's opening is larger than the request body limit; the attempt is not sent"
            );
            self.lock().unsent = Some(RefusalCode::UnsentOpenRefused);
            self.settle_attempt(&record);
            return false;
        }

        // The head built above is the one the open sends: it moves into the connection, which
        // keeps it for the dial (and wipes it) without copying it again.
        let opened = e.conns.open_owned(
            e.caller,
            need,
            &OpenDesc {
                completed_head: None,
                carrier,
                target: url,
                fields: &[],

                body: if request.text {
                    bytes::Bytes::new()
                } else {
                    std::mem::take(&mut request.body).into()
                },
                timeout_ms: cap_ms,
                method: &request.verb,
                head_target: path.as_bytes(),
                within: &within,

                member: &route.provider,

                unit: self.route.unit.get(),
                plaintext_accepted: !url_is_tls(url),
                open_body: request.open_body,
            },
            head,
            require_secure,
            carried.as_ref(),
        );
        let now_us = at.micros;
        let now_ms = now_us / 1000;
        match opened {
            Ok(conn) => {
                {
                    let mut w = self.lock();
                    if !w.live.as_ref().is_some_and(|l| {
                        l.record.attempt == record.attempt && l.member.destination == destination
                    }) {
                        drop(w);
                        let _closed = e.conns.close(e.caller, conn);
                        return false;
                    }
                    let sent_before_open = w.sent;
                    w.sent = true;
                    if let Some(live) = w.live.as_mut() {
                        live.need = Some(ride_named.unwrap_or(request.need));
                        live.sent_before_open = sent_before_open;
                        live.messages = rides_messages;
                        live.open_body = request.open_body;
                        live.open_left = open_left.unwrap_or(0);
                        live.conn = Some(conn);
                        live.anchor_ms = now_ms;
                    }
                }
                if request.text
                    && !request.body.is_empty()
                    && !self
                        .write_message_bytes(token, request.body, true, false, true, true)
                        .await
                {
                    return false;
                }
                true
            }

            Err(err) if err.is_auth() => {
                if self.owns_attempt(record.attempt, destination) {
                    {
                        let mut w = self.lock();
                        w.unsent = Some(RefusalCode::UnsentAuthFailed);
                        w.credential_refused = true;
                    }
                    warn_credential_refused(&route.provider, &route.base_url, err);
                }
                self.settle_attempt(&record);
                false
            }
            Err(err) => {
                if !self.owns_attempt(record.attempt, destination) {
                    return false;
                }
                let _ = self.no_answer(token, (record.attempt, destination), NoAnswer::of(err), at);
                self.lock().unsent = Some(RefusalCode::UnsentOpenRefused);
                false
            }
        }
    }

    /// A write failure (including cancellation) permanently cuts this attempt's send side.
    fn cut_attempt(&self, attempt: u32, destination: DestinationId) -> bool {
        let conn = {
            let mut w = self.lock();
            let Some(live) = w
                .live
                .as_mut()
                .filter(|l| l.record.attempt == attempt && l.member.destination == destination)
            else {
                return false;
            };
            live.write_closed = true;
            live.chain = None;
            live.frame_auth = None;
            live.conn.take()
        };
        if let Some(conn) = conn {
            let _ = self.egress.conns.close(self.egress.caller, conn);
        }
        true
    }

    fn cut_messages(&self) -> bool {
        let target = self
            .lock()
            .live
            .as_ref()
            .map(|l| (l.record.attempt, l.member.destination));
        target.is_some_and(|(attempt, destination)| self.cut_attempt(attempt, destination))
    }

    async fn encode_frame(
        &self,
        payload: &[u8],
        last: bool,
        now: Dialing,
        deadline: std::time::Instant,
    ) -> Option<Vec<u8>> {
        let (binding, chain, attempt, destination) = {
            let mut w = self.lock();
            let live = w.live.as_mut()?;
            (
                Arc::clone(live.frame_auth.as_ref()?),
                live.chain.take()?,
                live.record.attempt,
                live.member.destination,
            )
        };
        let input = busbar_ports::auth::FrameIn {
            chain: &chain,
            payload,
            last,
            now_s: now.secs,
        };
        let answer = tokio::time::timeout_at(
            deadline.into(),
            binding.frame(
                busbar_ports::CallCx {
                    deadline,
                    request_id: self.route.unit.get(),
                    stack: Default::default(),
                    mono_ns: now.mono_ns,
                    ledger: busbar_ports::ledger::LedgerKey::unit(self.route.unit.get()),
                },
                &input,
            ),
        )
        .await
        .ok()?
        .ok()?;
        let mut w = self.lock();
        let live = w.live.as_mut().filter(|l| {
            l.record.attempt == attempt && l.member.destination == destination && !l.write_closed
        })?;
        live.chain = Some(answer.chain_next);
        Some(answer.out)
    }

    async fn close_messages(&self, token: &Pass<Route>, orderly: bool) -> bool {
        if !orderly && self.lock().live.as_ref().is_some_and(|live| live.open_body) {
            self.cut_messages();
            return false;
        }
        self.write_message_bytes(token, Vec::new(), false, true, false, orderly)
            .await
    }

    async fn write_message_bytes(
        &self,
        token: &Pass<Route>,
        body: Vec<u8>,
        text: bool,
        last: bool,
        opening: bool,
        authenticate: bool,
    ) -> bool {
        let now = dialing(&self.egress.clock);
        let (conn, framed, attempt, destination, wait_ms, opening_body) = {
            let mut w = self.lock();
            let remaining = w.walk.ctx().remaining_ms(now.millis);
            let Some(live) = w.live.as_mut().filter(|l| {
                (!l.ended || l.open_body)
                    && !l.write_closed
                    && (l.open_body || l.answered || opening)
            }) else {
                return false;
            };
            if last && !live.messages && !live.open_body {
                return false;
            }
            let Some(conn) = live.conn else {
                return false;
            };
            if live.open_body && !last {
                if body.is_empty() && live.frame_auth.is_none() {
                    return false;
                }
                if !live.answered {
                    let Some(left) = live.open_left.checked_sub(body.len()) else {
                        return false;
                    };
                    live.open_left = left;
                }
            }
            let wait = if live.answered && (self.route.wants_stream || live.open_body) {
                self.egress
                    .send_ceiling_secs()
                    .max(1)
                    .saturating_mul(1000)
                    .saturating_sub(
                        u64::try_from(now.millis.saturating_sub(live.anchor_ms))
                            .unwrap_or(u64::MAX),
                    )
            } else if !live.answered {
                self.before_answer(live, now.millis, remaining)
            } else {
                remaining
            };
            (
                conn,
                authenticate && live.frame_auth.is_some(),
                live.record.attempt,
                live.member.destination,
                wait,
                live.open_body && !live.answered,
            )
        };
        let mut guard = FrameWrite {
            far: self,
            attempt,
            destination,
            complete: false,
        };
        if wait_ms == 0 {
            self.write_timed_out(token, attempt, destination);
            return false;
        }
        let deadline = now.at + Duration::from_millis(wait_ms);
        let operation = async {
            let wire = if framed {
                let Some(wire) = self.encode_frame(&body, last, now, deadline).await else {
                    self.lock().own_fault = true;
                    return false;
                };
                wire
            } else {
                body
            };
            if (!last || framed)
                && (!framed || !wire.is_empty())
                && !self
                    .write_to(
                        conn,
                        &wire,
                        text && !framed,
                        wire.is_empty() && !last,
                        opening_body,
                    )
                    .await
            {
                return false;
            }
            if last && !self.write_to(conn, &[], false, false, opening_body).await {
                return false;
            }
            true
        };
        match tokio::time::timeout_at(deadline.into(), operation).await {
            Ok(true) => {}
            Ok(false) => return false,
            Err(_) => {
                self.write_timed_out(token, attempt, destination);
                return false;
            }
        }
        if last {
            let mut w = self.lock();
            if let Some(live) = w
                .live
                .as_mut()
                .filter(|l| l.record.attempt == attempt && l.member.destination == destination)
            {
                live.write_closed = true;
                live.chain = None;
                live.frame_auth = None;
            }
        }
        guard.complete = true;
        true
    }

    fn write_timed_out(&self, token: &Pass<Route>, attempt: u32, destination: DestinationId) {
        self.lock().own_fault = true;
        self.no_answer(
            token,
            (attempt, destination),
            NoAnswer::Timeout,
            clocked(&self.egress.clock),
        );
    }

    async fn write_to(
        &self,
        conn: ConnId,
        body: &[u8],
        text: bool,
        empty_message: bool,
        opening_body: bool,
    ) -> bool {
        let e = self.egress;
        let (mut at, mut pause_ms) = (0, 1);
        loop {
            let wrote = if empty_message {
                e.conns.write_empty_message(e.caller, conn, text)
            } else {
                e.conns.write(e.caller, conn, &body[at..], true, text)
            };
            match wrote {
                Ok(n) if n != 0 || body.is_empty() => {
                    if opening_body {
                        if let Some(live) = self
                            .lock()
                            .live
                            .as_mut()
                            .filter(|live| live.conn == Some(conn))
                        {
                            live.sent_before_open = true;
                        }
                    }
                    at += n;
                    if at >= body.len() {
                        return true;
                    }
                    pause_ms = 1;
                }
                Ok(_) | Err(ConnError::Pending) => {
                    tokio::time::sleep(Duration::from_millis(pause_ms)).await;
                    pause_ms = (pause_ms * 2).min(WRITE_PAUSE_MAX_MS);
                }
                Err(err) => {
                    // A send-once walk reads the connector's evidence of this attempt as the read
                    // does (`next_piece`): an opening whose dial failed before a byte of it reached
                    // the wire was not sent, so the walk may still move to the next member.
                    let proven_unsent =
                        self.route.once && (e.conns.failed_before_send)(e.caller, conn);
                    // Core's own transport refused what core sent (`ConnCause::outbound`): not the far end.
                    let cause = e.conns.failure_cause(e.caller, conn);
                    let own = err == ConnError::Refused || cause.is_some_and(|c| c.outbound);
                    let mut w = self.lock();
                    w.own_fault |= own;
                    if let Some(live) = w
                        .live
                        .as_ref()
                        .filter(|live| live.conn == Some(conn) && live.open_body && !live.answered)
                    {
                        let sent_before_open = live.sent_before_open;
                        if err == ConnError::Refused {
                            w.sent = sent_before_open;
                            w.unsent = Some(RefusalCode::UnsentOpenRefused);
                        } else if err.is_auth() {
                            w.sent = sent_before_open;
                            w.unsent = Some(RefusalCode::UnsentAuthFailed);
                            w.credential_refused = true;
                        } else if proven_unsent {
                            w.sent = sent_before_open;
                        }
                    }
                    return false;
                }
            }
        }
    }

    async fn next_piece(&self, token: &Pass<Route>) -> Option<FarPiece> {
        let e = self.egress;
        let now = millis_of(e.clock.now());
        let (conn, answered, open_body, wait_ms, target) = {
            let w = self.lock();
            let live = w.live.as_ref()?;
            if live.ended {
                return None;
            }
            let conn = live.conn?;
            let remaining = w.walk.ctx().remaining_ms(now);

            let stream_left = || {
                let ceiling = e.send_ceiling_secs().max(1).saturating_mul(1000);
                let spent = u64::try_from(now.saturating_sub(live.anchor_ms)).unwrap_or(u64::MAX);
                ceiling.saturating_sub(spent)
            };
            let wait = match (live.answered, live.member.attempt_timeout_ms) {
                // An open body: its head was the bounded part; what follows is a stream.
                (true, _) if self.route.wants_stream || live.open_body => stream_left(),
                (true, _) => remaining.max(1),

                (false, _) => self.before_answer(live, now, remaining),
            };
            (
                conn,
                live.answered,
                live.open_body,
                wait,
                (live.record.attempt, live.member.destination),
            )
        };
        if wait_ms == 0 && !answered {
            return Some(self.no_answer(token, target, NoAnswer::Timeout, clocked(&e.clock)));
        }
        let mut scratch = Scratch::lend(&self.scratch);
        let mut fields = SecureVec::new();
        let read = tokio::time::timeout(
            Duration::from_millis(wait_ms),
            std::future::poll_fn(|cx| {
                e.conns
                    .poll_read_fields(e.caller, conn, cx, &mut scratch.buf, &mut fields)
            }),
        )
        .await;
        if !self.owns_attempt(target.0, target.1) {
            return None;
        }
        // The step resumes here, after its read: one reading for what it records.
        let at = clocked(&e.clock);
        if self.route.once
            && !answered
            && matches!(&read, Ok(Err(_)))
            && (e.conns.failed_before_send)(e.caller, conn)
        {
            let mut w = self.lock();
            if let Some(live) = w
                .live
                .as_ref()
                .filter(|l| (l.record.attempt, l.member.destination) == target)
            {
                w.sent = live.sent_before_open;
            }
        }
        let piece = match read {
            Err(_elapsed) if !answered => {
                if open_body {
                    tracing::warn!(
                        "no response head arrived within its budget while the request body was open; the attempt fails"
                    );
                }
                return Some(self.no_answer(token, target, NoAnswer::Timeout, at));
            }
            // The connector refused an open body before a byte of it was sent (its session does not
            // multiplex): the member is not charged, the walk moves on.
            Ok(Err(ConnError::Refused)) if !answered && open_body => {
                tracing::warn!(
                    "an open request body was refused: the member's session does not multiplex; the walk moves on"
                );
                // The session opened, but not a byte of the request went out: it is unsent.
                let mut w = self.lock();
                w.unsent = Some(RefusalCode::UnsentOpenRefused);
                w.sent = w.live.as_ref().is_some_and(|live| live.sent_before_open);
                drop(w);
                self.settle();
                return Some(fail_over());
            }

            Ok(Err(err)) if !answered && err.is_auth() => {
                {
                    let mut w = self.lock();
                    w.credential_refused = true;
                    w.unsent = Some(RefusalCode::UnsentAuthFailed);
                    w.sent = w.live.as_ref().is_some_and(|l| l.sent_before_open);
                }
                if let Some(route) = e.routes.get(&target.1) {
                    warn_credential_refused(&route.provider, &route.base_url, err);
                }
                self.settle();
                return Some(fail_over());
            }
            Ok(Err(ConnError::Fault)) if !answered => {
                let cause = e.conns.failure_cause(e.caller, conn);
                return Some(match cause {
                    Some(cause) if cause.stage == CAUSE_FRAMER && cause.outbound => {
                        self.local_fault(token, &cause)
                    }
                    // A proxy failure is the proxy's: v1.5.5 recorded it against the provider, so a proxy
                    // outage tripped every breaker. No member is charged; the walk moves on.
                    Some(cause) if cause.stage == CAUSE_PROXY => {
                        self.no_answer(token, target, NoAnswer::Proxy, at)
                    }
                    // The far end is not the destination configured: a possible interception, stated as
                    // such and never charged as an outage.
                    Some(ConnCause {
                        untrusted: Some(why),
                        text,
                        ..
                    }) => self.refuse_untrusted(why, &text, at.secs),
                    _ => self.no_answer(token, target, NoAnswer::of(ConnError::Fault), at),
                });
            }
            Ok(Err(err)) if !answered => {
                return Some(self.no_answer(token, target, NoAnswer::of(err), at));
            }

            Err(_) => {
                self.lock().own_fault = true;
                return Some(self.cut(token, at, None));
            }
            Ok(Err(_)) => {
                // A far end whose wire carries messages may have closed with a code of its own: the
                // connection table states it once the read has failed (`None` on every other wire).
                let close_code = e.conns.close_code(e.caller, conn);
                return Some(FarPiece {
                    close_code,
                    ..self.cut(token, at, close_code)
                });
            }
            Ok(Ok(piece)) => piece,
        };
        let buf = if fields.is_empty() {
            scratch.buf.as_slice()
        } else {
            fields.as_slice()
        };
        let out = match piece.kind {
            PieceKind::Completion => self.end(true),

            PieceKind::Fields if !answered => self.head(token, &piece, &buf[..piece.len], at),

            PieceKind::Fields | PieceKind::HookReply =>
            {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "one copy per far-end read piece: a body piece at most READ_BYTES (16 KiB, the reused scratch read), a trailer block is the PAIR records of one framer answer, read under that transport instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: Ceilings::max_out, 1 MiB default, plugin-loader/src/instance.rs) and reserved against the session's storage credit before it is held (busbar-core-connector framed_stream/session_storage.rs Payload::copy); the piece owns its bytes past the lent scratch"
                    )
                )]
                self.trailers(&piece, buf[..piece.len].to_vec())
            }
            PieceKind::Body if answered => {
                // A message transport far end that answered 101: the piece is of a message, and says so (its end
                // from the transport's own mark; its kind from the connection table, where it states one).
                let messages = self.lock().live.as_ref().is_some_and(|l| l.messages);
                self.capped(FarPiece {
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "one copy per far-end read piece: a body piece at most READ_BYTES (16 KiB, the reused scratch read), a trailer block is the PAIR records of one framer answer, read under that transport instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: Ceilings::max_out, 1 MiB default, plugin-loader/src/instance.rs) and reserved against the session's storage credit before it is held (busbar-core-connector framed_stream/session_storage.rs Payload::copy); the piece owns its bytes past the lent scratch"
                        )
                    )]
                    bytes: buf[..piece.len].to_vec(),
                    message: messages.then(|| FarMessage {
                        text: e.conns.message_text(e.caller, conn),
                        fin: piece.end,
                    }),
                    ..FarPiece::default()
                })
            }
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "one copy per far-end read piece: a body piece at most READ_BYTES (16 KiB, the reused scratch read), a trailer block is the PAIR records of one framer answer, read under that transport instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: Ceilings::max_out, 1 MiB default, plugin-loader/src/instance.rs) and reserved against the session's storage credit before it is held (busbar-core-connector framed_stream/session_storage.rs Payload::copy); the piece owns its bytes past the lent scratch"
                )
            )]
            PieceKind::Body => self.first_piece(token, &piece, buf[..piece.len].to_vec(), at),
        };

        drop(scratch);

        if out.fail_over {
            let failing = self
                .lock()
                .live
                .as_ref()
                .is_some_and(|l| l.failing.is_some());
            if failing {
                return Some(self.failed_over(token));
            }
        }
        Some(out)
    }

    fn head(
        &self,
        token: &Pass<Route>,
        piece: &busbar_contract::conn::Piece,
        block: &[u8],
        at: Clocked,
    ) -> FarPiece {
        use busbar_contract::transport::fields::lines;
        let ride = {
            let w = self.lock();
            w.live
                .as_ref()
                .and_then(|l| Some((l.member.destination, l.need?)))
        };
        let no_keep = ResponseKeep::default();
        let keep = ride
            .and_then(|(destination, need)| self.egress.routes.get(&destination)?.ride(need))
            .map_or(&no_keep, |ride| ride.keep);
        // A failing answer's `location` names a destination the remote side chose after the guard judged
        // this one (a redirect's target): it never reaches the plane, whatever the walk does with the
        // answer (docs/security.md, "Redirects are refused, never followed").
        let failing = !self.successful_head(piece);
        // A failing head while the request body is open: the body is shut, never ended (its stream is reset
        // when the attempt retires), and the walk or the plane decides as for a whole body.
        if failing {
            if let Some(live) = self.lock().live.as_mut().filter(|live| live.open_body) {
                live.write_closed = true;
            }
        }
        let mut answer = self.first_piece(token, piece, Vec::new(), at);
        // The head is read only for an answer that keeps it.
        if !answer.fail_over {
            // Written straight into the answer's own head: each line's name (lower-cased, read as
            // `from_utf8_lossy` reads it) into its own slot, judged there; a kept line's value
            // follows it, a dropped line's slot goes.
            answer.head.clear();
            if keep.mode == busbar_contract::conn::codes::KEEP_NAMED && keep.kept.is_empty() {
                return answer;
            }
            let connection_fields = || {
                lines(block).filter_map(|(field, value)| {
                    field.eq_ignore_ascii_case(b"connection").then_some(value)
                })
            };
            // Zero or one Connection field needs one scan of the block. Repeated fields still
            // participate in full, without allocating a per-response list.
            let mut fields = connection_fields();
            let first = fields.next();
            let multiple = first.is_some() && fields.next().is_some();
            let nominated = |name: &[u8]| {
                let names_field = |value: &[u8]| {
                    value
                        .split(|b| *b == b',')
                        .any(|token| token.trim_ascii().eq_ignore_ascii_case(name))
                };
                if multiple {
                    connection_fields().any(names_field)
                } else {
                    first.is_some_and(names_field)
                }
            };
            for (n, v) in lines(block) {
                let at = answer.head.len();
                answer.head.push((Vec::with_capacity(n.len()), Vec::new()));
                let (name, value) = &mut answer.head[at];
                push_lossy_bytes(name, n);
                name.make_ascii_lowercase();
                let kept = std::str::from_utf8(name).is_ok_and(|name| {
                    let names_elsewhere = failing && name == "location";
                    !names_elsewhere
                        && !nominated(name.as_bytes())
                        && keep.keeps(name, std::iter::empty())
                });
                if kept {
                    value.extend_from_slice(v);
                } else {
                    answer.head.truncate(at);
                }
            }
        }
        answer
    }

    fn trailers(&self, piece: &busbar_contract::conn::Piece, bytes: Vec<u8>) -> FarPiece {
        let mut out = FarPiece {
            bytes,
            fields: true,
            ..FarPiece::default()
        };
        let target = {
            let w = self.lock();
            w.live
                .as_ref()
                .filter(|l| {
                    piece.status_code.is_some()
                        && !matches!(piece.status, Some(WireStatusClass::Success) | None)
                        && l.error_left.is_none()
                        && l.unjudged.is_none()
                })
                .map(|l| (l.record.attempt, l.member.destination, l.owner))
        };
        // The trailers' status, read through the breaker table's owner column (CALLER-KEY rule 6).
        let classified = target.map(|(_, destination, owner)| {
            self.breaker().classify(
                destination,
                UpstreamStatus {
                    class: piece.status,
                    fault: busbar_kernel_breaker::classify::owned_fault(piece.fault, owner),
                    code: wire_code(piece),
                    retry_after: piece.retry_after_secs,
                },
            )
        });
        let mut w = self.lock();
        let Some(live) = w.live.as_mut() else {
            return out;
        };
        if let Some(code) = piece.status_code {
            out.status = Some((code, class_code(piece.status)));
        }
        if target.is_some_and(|(attempt, destination, _)| {
            (attempt, destination) == (live.record.attempt, live.member.destination)
        }) {
            if let Some(classified) = classified {
                live.unjudged = Some(Unjudged {
                    classified,
                    class: piece.status,
                    code: wire_code(piece),
                    retry_after: piece.retry_after_secs,
                    after_success: true,
                    plane: None,
                });
                live.ended = true;
                out.last = true;
            }
        }
        delivered(live, &out, self.route.wants_stream);
        drop(w);
        if out.last {
            self.settle_read();
        }
        out
    }

    fn capped(&self, piece: FarPiece) -> FarPiece {
        let mut w = self.lock();
        let Some(live) = w.live.as_mut() else {
            return piece;
        };
        let piece = cap(live, piece);
        delivered(live, &piece, self.route.wants_stream);
        drop(w);
        if piece.last {
            self.settle_read();
        }
        piece
    }

    fn cut(&self, token: &Pass<Route>, at: Clocked, close_code: Option<u32>) -> FarPiece {
        let e = self.egress;
        let target = {
            let w = self.lock();
            w.live
                .as_ref()
                .filter(|l| l.error_left.is_none())
                .map(|live| {
                    (
                        live.record.attempt,
                        live.member_set.clone(),
                        Self::metric_member_set(&live.member_set, &live.member).clone(),
                        live.member.destination,
                        live.probe,
                    )
                })
        };
        if let Some((attempt, member_set, metric_member_set, destination, probe_epoch)) = target {
            // Recorded as a 4xx answer is where it is no failure of the member: nothing is charged, and a probe the
            // attempt still holds is released as it retires ([`Retirement`]).
            let outcome = if member_failed(close_code) {
                tracing::warn!(
                    member_set = %member_set,
                    destination = destination.get(),
                    wants_stream = self.route.wants_stream,
                    "DIAG-B10 a reply cut after its answer charges the member's breaker a transient failure (a sub-threshold bench where the cell benches)"
                );
                Outcome::Transient { retry_after: None }
            } else {
                Outcome::RecordNothing
            };
            if self.breaker().observe_attempt(
                &member_set,
                destination,
                AttemptOutcome {
                    outcome,
                    probe_epoch,
                    reason: None,
                },
                at.secs,
                token,
            ) {
                e.telemetry.breaker_trip(&metric_member_set, destination);
            }
            if !self.owns_attempt(attempt, destination) {
                return FarPiece {
                    cut: true,
                    last: true,
                    ..FarPiece::default()
                };
            }
        }

        FarPiece {
            cut: true,
            ..self.end(false)
        }
    }

    fn end(&self, clean: bool) -> FarPiece {
        let mut w = self.lock();
        let mut refund = None;
        let target = w
            .live
            .as_ref()
            .map(|l| (l.record.attempt, l.member.destination));
        if let Some(live) = w.live.as_mut() {
            if !clean && live.spent && !live.taken {
                refund = Some(live.member.destination);
            }
            live.kept = clean && live.spent;
            live.spent = false;
            live.ended = true;

            let success = live.answered && live.error_left.is_none();
            if clean
                && success
                && !live.plane_fault
                && live.unjudged.is_none()
                && self.probe_of.is_none()
            {
                live.unjudged = Some(Unjudged::success());
            }
        }
        drop(w);
        if let Some(destination) = refund {
            self.breaker().refund_budget(destination);
        }
        if target.is_some_and(|(attempt, destination)| self.owns_attempt(attempt, destination)) {
            self.settle_read();
        }
        FarPiece {
            last: true,
            ..FarPiece::default()
        }
    }

    fn hold_plane_reading(&self) {
        let mut w = self.lock();
        if let Some(live) = w.live.as_mut().filter(|l| {
            l.answered
                && !l.ended
                && l.failing.is_none()
                && l.error_left.is_none()
                && !l.plane_fault
        }) {
            live.unjudged.get_or_insert_with(Unjudged::success);
        }
    }

    fn successful_head(&self, piece: &busbar_contract::conn::Piece) -> bool {
        matches!(piece.status, Some(WireStatusClass::Success) | None)
            || (piece.kind == PieceKind::Fields
                && piece.status_code == Some(101)
                && self.lock().live.as_ref().is_some_and(|live| live.messages))
    }

    fn first_piece(
        &self,
        token: &Pass<Route>,
        piece: &busbar_contract::conn::Piece,
        bytes: Vec<u8>,
        at: Clocked,
    ) -> FarPiece {
        let e = self.egress;
        let far_status = Some((piece.status_code.unwrap_or(0), class_code(piece.status)));
        let success = self.successful_head(piece);
        let (target, owner, dialled_us) = {
            let mut w = self.lock();
            let Some(live) = w.live.as_mut() else {
                return fail_over();
            };
            live.answered = true;
            (
                (live.record.attempt, live.member.destination),
                live.owner,
                live.attempt_start_us,
            )
        };
        // The transport's reading, through the breaker table's owner column (CALLER-KEY rule 6): the upstream
        // refusing the caller's own credential is the caller's fault, never the member's.
        let status = UpstreamStatus {
            class: piece.status,
            fault: busbar_kernel_breaker::classify::owned_fault(piece.fault, owner),
            code: wire_code(piece),
            retry_after: piece.retry_after_secs,
        };
        let now = at.secs;
        if self.probe_of.is_some() {
            if success {
                let _retirement = self.retiring();
                let live = {
                    let mut w = self.lock();
                    if !w
                        .live
                        .as_ref()
                        .is_some_and(|l| (l.record.attempt, l.member.destination) == target)
                    {
                        return fail_over();
                    }
                    // A success-class answer reads as a success, as on the request path.
                    w.probe_read = Some(Outcome::Success);
                    let mut live = w.live.take();
                    if let Some(live) = live.as_mut() {
                        live.ended = true;
                    }
                    live
                };
                // The answer goes to the plane, whose finding is the probe's one verdict.
                if let Some(live) = live {
                    let mut retirement = Retirement { owner: self, live };
                    retirement.live.probe = None;
                    retirement.finish();
                }
            } else {
                // The transport's reading, classified as the request path classifies it, is held for the
                // probe service; nothing is recorded here.
                let read = self.breaker().classify(target.1, status).outcome;
                let mut guard = self.lock();
                let w = &mut *guard;
                if let Some(live) = w
                    .live
                    .as_mut()
                    .filter(|l| (l.record.attempt, l.member.destination) == target)
                {
                    live.ended = true;
                    w.probe_read = Some(read);
                }
            }
            return FarPiece {
                bytes,
                status: far_status,
                last: true,
                ..FarPiece::default()
            };
        }
        if success {
            let (mut reading, degraded) = {
                let mut w = self.lock();
                let Some(live) = w
                    .live
                    .as_mut()
                    .filter(|l| (l.record.attempt, l.member.destination) == target)
                else {
                    return fail_over();
                };
                (Reading::take(self, live), live.degraded)
            };
            self.breaker().observe_attempt(
                &reading.member_set,
                target.1,
                AttemptOutcome {
                    outcome: Outcome::Success,
                    probe_epoch: reading.probe,
                    reason: None,
                },
                now,
                token,
            );
            reading.probe = None;
            // The member's time to this answer head: the head's own reading less the dial's, the
            // signal the ordering hooks rank on (1.5.5 folded it in at the same point).
            if dialled_us != 0 {
                let micros = at.micros.saturating_sub(dialled_us);
                self.breaker()
                    .record_head_time(target.1, u64::try_from(micros).unwrap_or(u64::MAX));
            }
            let spent = self.breaker().spend_budget(target.1);
            let committed = {
                let mut w = self.lock();
                if let Some(live) = w
                    .live
                    .as_mut()
                    .filter(|l| (l.record.attempt, l.member.destination) == target)
                {
                    live.spent = spent;
                    live.delivered = self.route.wants_stream && !bytes.is_empty();
                    true
                } else {
                    false
                }
            };
            if !committed {
                if spent {
                    self.breaker().refund_budget(target.1);
                }
                return fail_over();
            }
            if !self.owns_attempt(target.0, target.1) {
                return fail_over();
            }
            return FarPiece {
                bytes,
                status: far_status,
                relayed: degraded,
                ..FarPiece::default()
            };
        }
        let classified = self.breaker().classify(target.1, status.clone());
        let hard = matches!(classified.disposition, Disposition::HardDown);
        let client_fault = matches!(classified.disposition, Disposition::ClientFault);
        let mut w = self.lock();
        let Some(live) = w
            .live
            .as_mut()
            .filter(|l| (l.record.attempt, l.member.destination) == target)
        else {
            return fail_over();
        };
        // CALLER-KEY rule 7 (designer 2A-sec P2): the upstream refused the key the caller presented on its carrier
        // (401/403 to a Caller-source attempt). Its answer is not relayed: the attempt fails over charged to no one
        // (the owner column read it as the caller's), and a walk this ends answers core's 401 with its published
        // code and the one sentence naming the carrier (BUSBAR-4073), never the upstream's body.
        if piece.fault == Some(WireFault::Hard) {
            if let Some(field) = live.credential.caller_carrier().map(Box::<str>::from) {
                let set = live.member_set.clone();
                live.failing = Some(classified);
                w.credential_refused = true;
                w.caller_carrier = Some(field.clone());
                w.caller_key_refused = true;
                drop(w);
                // RB2: counted and audited as an absent key is, under the set the attempt walked; the walk ends
                // (`next_member`: the same key at the next member is the same refusal).
                let provider = e
                    .routes
                    .get(&target.1)
                    .map(|route| route.provider.clone())
                    .unwrap_or_default();
                self.caller_refused(&set, &provider, &field, true);
                return fail_over();
            }
        }
        if client_fault || hard || live.degraded || self.route.once {
            live.unjudged = Some(Unjudged {
                classified,
                class: status.class,
                code: status.code,
                retry_after: status.retry_after,
                after_success: false,
                plane: None,
            });
            live.error_left = Some(e.error_body_max);
            let relayed = live.degraded;
            let piece = cap(
                live,
                FarPiece {
                    bytes,
                    status: far_status,
                    relayed,
                    ..FarPiece::default()
                },
            );
            drop(w);
            if piece.last {
                self.settle_read();
            }
            return piece;
        }
        live.failing = Some(classified);
        fail_over()
    }

    fn failed_over(&self, token: &Pass<Route>) -> FarPiece {
        let e = self.egress;
        let target = {
            let w = self.lock();
            let Some(live) = w.live.as_ref().filter(|l| l.failing.is_some()) else {
                return fail_over();
            };
            (live.record.attempt, live.member.destination)
        };
        let _retirement = self.retiring();
        let live = {
            let mut w = self.lock();
            if w.live.as_ref().is_some_and(|l| {
                l.failing.is_some() && (l.record.attempt, l.member.destination) == target
            }) {
                w.live.take()
            } else {
                None
            }
        };
        if let Some(live) = live {
            let mut retirement = Retirement { owner: self, live };
            let live = &mut retirement.live;
            if let Some(classified) = live.failing.take() {
                let member_set = Self::metric_member_set(&live.member_set, &live.member).clone();
                let destination = live.member.destination;
                self.record(live, token, classified, secs_of(e.clock.now()));
                e.telemetry.upstream_failure_stated(
                    &member_set,
                    destination,
                    classified.label,
                    live.stated.as_ref(),
                );
                e.telemetry.failover(&member_set, classified.label);
                // A size refusal (ContextLength) is not the member's fault: it records nothing, never
                // benches, and the walk continues. Core reads no size from it; a plane that knows what the
                // next member needs raises it (W_NEEDS) and the walk meets it by capacity.
                self.lock().failed = Some(classified.label);
            }
            retirement.finish();
        }
        fail_over()
    }
}

impl Drop for EgressFarEnd<'_> {
    fn drop(&mut self) {
        let live = self
            .state
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .live
            .take();
        self.retire(live);
    }
}

impl FarEnd for EgressFarEnd<'_> {
    /// The member's wait is its breaker cell's cooldown, and the cell is the member set's the member was
    /// taken from: the request's own, else one the walk spilled into (`on_exhausted: fallback`;
    /// UNTRUSTED-HOLD-SET: a per-set rule follows the fallback).
    fn member_wait(&self, token: &Pass<Route>, member: &str) -> Option<u32> {
        let own = self.route.member_set.as_str();
        let held_by = |set: &MemberSet| {
            set.members()
                .iter()
                .find(|m| super::route::operator_name(m.name.as_bytes()) == member.as_bytes())
                .map(|m| m.destination)
        };
        let w = self.lock();
        let ctx = w.walk.ctx();
        let found = self
            .egress
            .member_sets
            .get(own)
            .and_then(|set| held_by(set).map(|d| (set, d)))
            .or_else(|| {
                self.egress
                    .member_sets
                    .iter()
                    .filter(|(name, _)| name.as_str() != own && ctx.is_set_visited(name.as_str()))
                    .find_map(|(_, set)| held_by(set).map(|d| (set, d)))
            });
        drop(w);
        let (member_set, destination) = found?;
        let left = self.breaker().cooldown_remaining(
            &member_set.name,
            destination,
            secs_of(self.egress.clock.now()),
            token,
        );
        Some(u32::try_from(left.max(1)).unwrap_or(u32::MAX))
    }

    fn stated(&self, _token: &Pass<Route>, labels: StatedLabels) {
        if let Some(live) = self.lock().live.as_mut() {
            live.stated = Some(labels);
        }
    }

    fn judged(&self, token: &Pass<Route>, fault: u8) {
        self.judged_stating(token, fault, None);
    }

    /// The plane's wait joins the answer's own (the longer one holds) before the verdict is recorded, so the
    /// breaker's classification and the walk's exhaustion wait read it (IF §12.3).
    fn judged_waiting(
        &self,
        token: &Pass<Route>,
        fault: u8,
        retry_after_s: Option<u64>,
        reason: Option<&str>,
    ) {
        if let Some(wait) = retry_after_s {
            if fault != FAULT_NONE {
                self.hold_plane_reading();
            }
            let mut w = self.lock();
            if let Some(held) = w.live.as_mut().and_then(|live| live.unjudged.as_mut()) {
                held.retry_after = Some(held.retry_after.map_or(wait, |stated| stated.max(wait)));
            }
        }
        self.judged_stating(token, fault, reason);
    }

    /// The plane classified the attempt in hand as failed: its verdict, its wait and its reason are
    /// held with the reading, by value, before anything else can settle it. Nothing is recorded
    /// here; the plane's judgement records it, or the settle, retirement or drop that comes first.
    fn classified(
        &self,
        _token: &Pass<Route>,
        fault: u8,
        retry_after_s: Option<u64>,
        reason: Option<&str>,
    ) {
        if fault == FAULT_NONE {
            return;
        }
        self.hold_plane_reading();
        let mut w = self.lock();
        let Some(live) = w.live.as_mut() else {
            return;
        };
        if let (Some(wait), Some(held)) = (retry_after_s, live.unjudged.as_mut()) {
            held.retry_after = Some(held.retry_after.map_or(wait, |stated| stated.max(wait)));
        }
        live.hold_plane_verdict(fault, reason);
    }

    fn taken(&self, _token: &Pass<Route>) {
        if let Some(live) = self.lock().live.as_mut() {
            live.taken = true;
        }
    }

    fn judged_stating(&self, token: &Pass<Route>, fault: u8, reason: Option<&str>) {
        if fault != FAULT_NONE {
            self.hold_plane_reading();
        }
        let (target, held, mut read, refund, ended) = {
            let mut w = self.lock();
            let Some(live) = w.live.as_mut() else {
                return;
            };
            if fault != FAULT_NONE {
                // The verdict and its reason ride in the held reading, by value, to its record.
                live.hold_plane_verdict(fault, reason);
            }
            let refund = if fault != FAULT_NONE && (live.spent || live.kept) && !live.taken {
                live.kept = false;
                live.spent = false;
                Some(live.member.destination)
            } else {
                None
            };
            let held = if fault != FAULT_NONE || live.ended {
                live.unjudged.take()
            } else {
                None
            };
            let read = held.as_ref().map(|_| Reading::take(self, live));
            (
                (live.record.attempt, live.member.destination),
                held,
                read,
                refund,
                live.ended,
            )
        };

        if let Some(destination) = refund {
            self.breaker().refund_budget(destination);
        }
        if let (Some(held), Some(read)) = (held, read.as_mut()) {
            self.record_held(read, held, Some(token));
        }
        let retired = {
            let mut w = self.lock();
            if let Some(live) = w
                .live
                .as_mut()
                .filter(|l| (l.record.attempt, l.member.destination) == target)
            {
                if let Some(read) = read.as_mut() {
                    live.probe = read.probe.take();
                }
                if ended {
                    if fault == FAULT_NONE && !live.delivered {
                        w.completed =
                            Some((live.member_set.clone(), live.member.clone(), live.call));
                    }
                    w.live.take()
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(read) = read {
            self.release_reading(read);
        }
        self.retire(retired);
    }

    fn deadline_ns(&self, now_ns: u64) -> u64 {
        self.egress.deadline_ns(&self.route, now_ns)
    }

    fn member<'a>(
        &'a self,
        token: &'a Pass<Route>,
        _attempt_no: u32,
    ) -> impl Future<Output = Pick> + Send + 'a {
        self.next_member(token)
    }

    fn attempt_span(&self, _token: &Pass<Route>) -> tracing::Span {
        // Below the hot-path level the span is disabled: take no lock for its fields.
        if !crate::observability::hotpath_enabled() {
            return tracing::Span::none();
        }
        let w = self.lock();
        let Some(live) = w.live.as_ref() else {
            return tracing::Span::none();
        };
        let span = super::timing::attempt_span();
        span.record("lane", live.member.destination.get());
        span.record("degraded", live.degraded);
        span
    }

    fn send<'a>(
        &'a self,
        token: &'a Pass<Route>,
        request: OutboundRequest,
    ) -> impl Future<Output = bool> + Send + 'a {
        self.send_attempt(token, request)
    }

    fn next<'a>(
        &'a self,
        token: &'a Pass<Route>,
    ) -> impl Future<Output = Option<FarPiece>> + Send + 'a {
        self.next_piece(token)
    }

    async fn followup<'a>(&'a self, token: &'a Pass<Route>, mut request: OutboundRequest) -> bool {
        let taken = {
            let mut w = self.lock();
            if w.live.is_some() || w.walking || w.retiring != 0 || self.probe_of.is_some() {
                tracing::warn!(
                    live = w.live.is_some(),
                    ended = w.live.as_ref().is_some_and(|live| live.ended),
                    walking = w.walking,
                    retiring = w.retiring,
                    probe = self.probe_of.is_some(),
                    "a further exchange was refused before continuation"
                );
                return false;
            }
            let Some((member_set, member, call)) = w.completed.take() else {
                tracing::warn!("a further exchange has no completed response to continue");
                return false;
            };
            if call != token.call()
                || member_set != request.member_set
                || member.name != request.member
            {
                tracing::warn!(
                    same_call = call == token.call(),
                    same_member_set = member_set == request.member_set,
                    same_member = member.name == request.member,
                    "a further exchange does not name its completed response"
                );
                return false;
            }
            // Shape consults this far end's locks, so call it outside the state lock.
            w.walking = true;
            (member_set, member.destination, w.walk.clone())
        };
        let (member_set, destination, walk) = taken;
        let mut walking = Walking { owner: self, walk };
        let ports = self.egress.ports(self.breaker());
        let at = self.egress.clock.now(); // time: threaded by step 7
        let Some(taken) =
            walking
                .walk
                .continue_member(&ports, &member_set, destination, self, token, at)
        else {
            tracing::warn!(
                expired = walking.walk.ctx().elapsed(at),
                previously_taken = walking.walk.ctx().is_excluded(destination),
                "a further exchange was refused by member admission"
            );
            return false;
        };
        request.attempt_no = taken.attempt;
        self.admit_taken(taken, token.call());
        drop(walking);
        let sent = self.send_attempt(token, request).await;
        if !sent {
            let w = self.lock();
            tracing::warn!(
                unsent = ?w.unsent,
                refused = ?w.refused,
                credential_refused = w.credential_refused,
                "a further exchange was admitted but its send was refused"
            );
        }
        sent
    }

    fn candidates(
        &self,
        _token: &Pass<Route>,
        signals: crate::hooks::RequestedSignals,
        each: &mut dyn FnMut(CandidateFacts, &Text),
    ) -> bool {
        use busbar_contract::signal::Signal;
        let Some(member_set) = self.egress.member_sets.get(&self.route.member_set) else {
            return false;
        };
        // The opt-in signals are read only for a hook that declared them (§E, #459), and the
        // clock only for a reading of the breaker.
        let state = signals.wants(Signal::CandidateBreakerState);
        let error_rate = signals.wants(Signal::CandidateErrorRate);
        let p95 = signals.wants(Signal::CandidateLatencyP95Ms);
        let now = (state || error_rate).then(|| secs_of(self.egress.clock.now()));
        let needs = self.held_needs();
        // Indexes are stable positions in this exact admissible member set, including filtered gaps.
        for (idx, m) in member_set.admissible_members().iter().enumerate() {
            if !self.grants_member(member_set.name.as_str(), m, &needs) {
                continue;
            }
            let facts = self.facts_of(m);
            let reading = now.map_or_else(Default::default, |now| {
                self.breaker
                    .member_reading(&member_set.name, m.destination, now, state, error_rate)
            });
            // Every text is shared: the operator's facts, the member's name, its route's provider.
            each(
                CandidateFacts {
                    idx,
                    wire_name: facts
                        .filter(|f| !f.wire_name.is_empty())
                        .map_or_else(|| m.name.clone(), |f| f.wire_name.clone()),
                    provider: self
                        .egress
                        .routes
                        .get(&m.destination)
                        .map(|r| r.provider.clone())
                        .unwrap_or_default(),
                    weight: m.weight,
                    tier: facts.and_then(|f| f.tier.clone()),
                    // Core keeps no window or price of a member: it shows the capacities the member
                    // states, opaque and shared with the walk.
                    capacity: Arc::clone(&m.capacity),
                    route_cost: busbar_contract::signal::SignalBag::new(),
                    tags: facts.map(|f| Arc::clone(&f.tags)).unwrap_or_default(),
                    latency_ms: self.breaker.head_time_ms(m.destination),
                    // An uncapped member shows the record's ceiling, as 1.5.5's unbounded lane did.
                    available_concurrency: self
                        .egress
                        .capacity
                        .available(m.destination)
                        .unwrap_or(UNCAPPED_FREE),
                    budget_remaining: self.breaker.budget_remaining(m.destination),
                    breaker_state: reading.state,
                    error_rate: reading.error_rate,
                    latency_p95_ms: p95
                        .then(|| self.breaker.head_time_p95_ms(m.destination))
                        .flatten(),
                },
                &m.name,
            );
        }
        true
    }

    fn scope(&self, _token: &Pass<Route>) -> Option<super::RoutedScope> {
        let member_set = self.egress.member_sets.get(&self.route.member_set)?;
        Some(super::RoutedScope {
            member_set: member_set.name.clone(),
            container: Text::EMPTY,
        })
    }

    fn remaining(&self, _token: &Pass<Route>) -> Option<usize> {
        let mut w = self.lock();
        let Some((name, primary)) = w.walk.walking() else {
            return Some(0);
        };
        let member_set = self.egress.member_sets.get(name)?;
        Some(w.walk.untried(member_set, self, primary))
    }

    fn failure(&self, _token: &Pass<Route>) -> Option<&'static str> {
        self.lock().failed
    }

    fn unsent(&self, _token: &Pass<Route>) -> Option<RefusalCode> {
        let w = self.lock();
        w.local.or_else(|| w.unsent.filter(|_| !w.sent))
    }

    fn credential_refused(&self, _token: &Pass<Route>) -> bool {
        self.lock().credential_refused
    }

    fn own_fault(&self, _token: &Pass<Route>) -> bool {
        self.lock().own_fault
    }

    fn untrusted(&self, _token: &Pass<Route>) -> bool {
        let w = self.lock();
        // Every attempt refused not trusted, and every member passed over held not trusted: no member
        // served and none is down or busy for another reason.
        let refused = w.untrusted_refused.saturating_add(w.untrusted_held);
        refused > 0 && w.untrusted_refused == w.attempts && w.passed_over == 0
    }

    fn connect_required(&self, _token: &Pass<Route>) -> Option<Box<str>> {
        self.lock().connect_required.clone()
    }

    fn caller_carrier(&self, _token: &Pass<Route>) -> Option<Box<str>> {
        self.lock().caller_carrier.clone()
    }

    fn caller_key_refused(&self, _token: &Pass<Route>) -> bool {
        let w = self.lock();
        w.caller_carrier.is_some() && w.caller_key_refused
    }

    async fn challenged<'a>(&'a self, _token: &'a Pass<Route>, challenge: &'a str) {
        use crate::connections::Challenged;
        // Only an attempt to a caller-mode member holds a binding to settle; the binding itself ignores the
        // challenge unless its style declared STYLE_CHALLENGE (C6).
        let Some((binding, presented)) = self.lock().caller_attempt.clone() else {
            return;
        };
        let now = dialing(&self.egress.clock);
        let cx = busbar_ports::CallCx {
            deadline: now.at + Duration::from_millis(self.attempt_cap(now.millis)),
            request_id: self.route.unit.get(),
            stack: Default::default(),
            mono_ns: now.mono_ns,
            ledger: busbar_ports::ledger::LedgerKey::unit(self.route.unit.get()),
        };
        let settled = binding
            .grants
            .challenged(
                cx,
                self.route.subject.as_deref(),
                &binding.upstream,
                challenge,
                presented,
            )
            .await;
        let mut w = self.lock();
        match settled {
            // C4: the first challenged member's URL wins.
            Challenged::Connect(url) => {
                if w.challenge_url.is_none() {
                    w.challenge_url = Some(url.unwrap_or_default());
                }
            }
            Challenged::Denied => w.challenge_denied = true,
            Challenged::Refreshed | Challenged::Ignored => {}
        }
    }

    fn challenge_url(&self, _token: &Pass<Route>) -> Option<Box<str>> {
        self.lock().challenge_url.clone()
    }

    fn challenge_denied(&self, _token: &Pass<Route>) -> bool {
        self.lock().challenge_denied
    }

    fn uncredentialed(&self, _token: &Pass<Route>) -> bool {
        matches!(self.lock().caller_attempt, Some((_, false)))
    }

    fn need(&self, _token: &Pass<Route>, needs: &Needs) {
        let mut held = self.held_needs();
        if *held != *needs {
            held.clone_from(needs);
        }
    }

    fn constrain(&self, _token: &Pass<Route>, constraint: Constraint) {
        *self
            .constraint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(constraint);
    }

    fn write<'a>(
        &'a self,
        token: &'a Pass<Route>,
        request: OutboundRequest,
    ) -> impl Future<Output = bool> + Send + 'a {
        self.write_message_bytes(token, request.body, request.text, false, false, true)
    }

    fn close<'a>(
        &'a self,
        token: &'a Pass<Route>,
        orderly: bool,
    ) -> impl Future<Output = bool> + Send + 'a {
        self.close_messages(token, orderly)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/far_end_tests.rs"]
pub(super) mod tests;

fn delivered(live: &mut Live, piece: &FarPiece, streamed: bool) {
    if streamed && live.answered && live.error_left.is_none() && !piece.bytes.is_empty() {
        live.delivered = true;
    }
}

fn cap(live: &mut Live, mut piece: FarPiece) -> FarPiece {
    let Some(left) = live.error_left.as_mut() else {
        return piece;
    };
    if piece.bytes.len() <= *left {
        *left -= piece.bytes.len();
        return piece;
    }
    piece.bytes.truncate(*left);
    *left = 0;
    live.ended = true;
    piece.last = true;
    piece
}

impl<'a> std::fmt::Debug for Ride<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ride")
            .field("need", &self.need)
            .field("keep", &self.keep)
            .field("base_url", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    #[test]
    fn read_bytes_admits_n_and_refuses_n_plus_one() {
        assert_eq!(READ_BYTES, 16 * 1024);
        assert_eq!(READ_BYTES, 16_384);
    }

    #[test]
    fn uncapped_free_sentinel_is_distinct_and_pinned() {
        // The candidate record's ceiling: `available_concurrency` is a u32.
        assert_eq!(UNCAPPED_FREE, 4_294_967_295);
        assert_eq!(u32::try_from(UNCAPPED_FREE), Ok(u32::MAX));
        assert_eq!(usize::try_from(u32::MAX), Ok(UNCAPPED_FREE));
    }

    #[test]
    fn write_pause_max_ms_holds_at_its_boundary() {
        assert_eq!(WRITE_PAUSE_MAX_MS, 64);
    }
}
