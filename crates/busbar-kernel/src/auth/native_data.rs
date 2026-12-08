// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native DATA authorization retains the original physical request, selected resources and
//! real verification. Registration and monetary admission cannot reconstruct this proof.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use busbar_contract::records::VirtualKey;
use busbar_contract::services::Caller;
use busbar_ports::CallCx;

use super::admission_table::{admission_of, Admission, NotMounted, Offered, Policy, Verified};
use super::native_chain::{NativeChain, NativePreparedAnswer, PreparedNativeIdentity};
use super::native_ticket::{
    holds_issued, Presented as TicketPresented, Serving, TicketDesk, TicketJudged, TicketRefused,
};
use super::route_record::{Money, RouteRecord, Who};
use crate::host_services::{InvocationContext, ServingGeneration};
use crate::inbound::native::{
    AuthorizedPhysicalData, DataPreparation, DataPreparationDenied, DataPreparationSuccess,
    PhysicalExecutionOwner, RequestBinding, RouteBinding, RouteTarget,
};
pub(crate) use crate::off_path::auth::native_data::instance_challenge;
pub use crate::off_path::auth::native_data::{
    gate_consumed, withheld_carriers, withheld_on_seat, GateReader,
};
use crate::plane_driver::port::PortSeat;
use crate::plane_driver::port_admission::{AdmittedUnit, Pending};
use crate::plane_driver::port_routes::Mounted;
use crate::plane_driver::request_admission::{
    AdmittedRequest, RequestAllocation, RequestMemberSetReceipt, RequestRoutes,
};
use crate::refusal::ClientRefusal;
use crate::resource_admission::{ResourceInventory, SelectedResources};
use crate::state::{AdmissionLease, App};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataRefused {
    Unsupported,
    Binding,
    Cancelled,
    Capacity,
    /// The request could not pay for its credential lines (`native_keys::HeadCredentials`, the
    /// head charge): no refusal-table row, the request ends unanswered. Told apart from every
    /// other [`Self::Capacity`] so only this one is counted as `credential_budget`.
    UnpaidCredentials,
    Credential,
    Policy,
    /// The key is disabled (refusal row 3): a verified caller, refused 403.
    Disabled,
    /// The request's body ran past the cap (refusal row 6): 413, to a verified caller.
    TooLarge,
    /// The request carried trailers (refusal row 8): 400, to a verified caller.
    Trailers,
    /// The key does not hold what the request selected (refusal row 10): 403.
    Scope,
    /// An upgrade route's request does not ask to switch protocols (§12.27 step 1): 400, to a
    /// verified caller.
    NotAnUpgrade,
    /// The listener has no transport that can carry the upgrade (§12.27 step 1): 501, to a verified
    /// caller.
    NoUpgradeTransport,
    Replay,
    Unit,
    Unavailable,
}

impl DataRefused {
    /// The row of the refusal table this reason is answered by; `None` for a reason that is the
    /// engine's own fault or the request's end (no answer exists to write: the request is
    /// cancelled). `presented`: a credential carrier of the route was on the head.
    pub fn refusal(self, presented: bool) -> Option<super::admission_table::Refusal> {
        use super::admission_table::Refusal;
        match self {
            Self::Credential | Self::Policy => Some(Refusal::Unverified { presented }),
            Self::Disabled => Some(Refusal::KeyDisabled),
            Self::Scope => Some(Refusal::ScopeDenied),
            Self::TooLarge => Some(Refusal::BodyTooLarge),
            Self::Trailers => Some(Refusal::Trailers),
            Self::Replay => Some(Refusal::Replayed),
            Self::NotAnUpgrade => Some(Refusal::NotAnUpgrade),
            Self::NoUpgradeTransport => Some(Refusal::NoUpgradeTransport),
            // A verifier that could not answer is not a denial: 503, never 401 (row 2a).
            Self::Unavailable => Some(Refusal::VerifierUnavailable),
            Self::Unsupported
            | Self::Binding
            | Self::Cancelled
            | Self::Capacity
            | Self::UnpaidCredentials
            | Self::Unit => None,
        }
    }

    /// The caller was verified before this refusal, so its plane may render the answer.
    pub fn after_verification(self) -> bool {
        matches!(
            self,
            Self::Disabled
                | Self::Scope
                | Self::TooLarge
                | Self::Trailers
                | Self::NotAnUpgrade
                | Self::NoUpgradeTransport
        )
    }
}

/// Actual immutable candidate owners. Root assembles these; none is a plugin proof.
pub struct DataRouteOwners {
    pub generation: Arc<ServingGeneration>,
    /// The configured resources a selecting route selects from; `None` for a route that selects
    /// none (it declares no resource kinds).
    pub inventory: Option<Arc<ResourceInventory>>,
    pub chain: Arc<NativeChain>,
    pub keys: Arc<crate::door::UnitKeyMint>,
    pub routes: Arc<RequestRoutes>,
    /// On a listing other planes declare too (one line, root's shared listing): the walk kinds of
    /// those other declarers. A key holding a grant of any of them, or of the route's own kinds,
    /// passes the kind judgement ([`NativeDataRoute::holds_scope`]); empty everywhere else.
    pub listing_kinds: Arc<[Box<str>]>,
}

/// One canonical physical route and its candidate's actual native owners. No App Arc cycle.
pub struct NativeDataRoute {
    binding: Arc<RouteBinding>,
    caller: Caller,
    owners: DataRouteOwners,
    cost: Arc<crate::cost::CostBasis>,
    /// The carriers every request on this route withholds from the plane ([`withheld_carriers`]).
    withheld: Arc<[Box<str>]>,
    /// The same carriers, to ask by name in any case.
    withheld_names: super::native_chain::HeaderNames,
    /// The audience the route's plane is bound to (its `canonical_uri`): a bearer that states an
    /// audience must state this one.
    audience: Option<Arc<str>>,
    /// Core's public URL as the route's plane instance is given it (`PortSeat::public_url`), kept
    /// at bind: the origin a proof of possession names ([`Self::proof_url`]).
    public_url: Option<Arc<str>>,
    challenge: Option<Box<str>>,
    record: RouteRecord,
    admission: Admission,
    /// The ticket desk of the route's plane instance; `None` where core's ticket store is shut.
    /// A ticket route redeems at it ([`Self::prepare_ticket`]); every route of the instance
    /// enters its authorized principals in it, so a mint made while they are served is bound to
    /// their key ([`PendingData::complete`]).
    ticket: Option<Arc<TicketDesk>>,
    /// The plane's root term (D_ROOT_TERM, `PortDriver::root_term`): the kind a credential core issued for this
    /// route must name when its scope is none ([`super::native_ticket::issued_for_route`]).
    root_term: Option<Arc<str>>,
}

/// The class a request is handed to its plane as (`PlaneIn.auth`, core's `route_who` bits; the loader tells
/// the plane the `CALLER_*` class, `PlaneReq.auth`): a data route that verifies its caller runs a principal,
/// whether the caller presented a principal's credential or one core issued (`ticket`), so the plane is told
/// `CALLER_HOLDER` either way. The plane knows the latter by its non-empty `ticket_record`, never by the class.
const fn auth_class(_ticket: bool) -> u32 {
    busbar_ports::plane::route_who::PRINCIPAL
}

/// How the listener plan mounts one declared route ([`NativeDataRoute::planned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Planned {
    /// Bind a [`NativeDataRoute`] with the route's chain: the listener verifies, then serves by
    /// the route's admission (with a unit, or verified and not billed).
    Data,
    /// Bind a `NativeUpgradeRoute` with the route's chain.
    Upgrade,
    /// Bind a `NativeSignedRoute` (`auth::native_signed_route`) with the route's own chain as its
    /// signature verifier: the listener reads the bounded body, verifies it, then serves with no
    /// unit. Only where a signature verifier is configured for the route (`Offered`).
    Signed,
    /// The admin plan's: not a data listener's route.
    Admin,
    /// Not mounted, for a reason that is the operator's configuration.
    NotMounted(NotMounted),
}

const OTHER_PATH_SIGNED: &str = "a signed route is served by the listener's signed-ingress class";
const NO_RESOURCE_FOR_ITS_MOUNT: &str =
    "the plane states its mount and no public URL is configured to \
     name the resource it is, so a route that reads a credential would be served unbound";
const OTHER_PATH_OPERATOR: &str = "an admin route is served by the admin door";
const NO_CONFIGURED_MEMBER: &str =
    "no configured member routes to this plane, so the route has nothing to reach";

/// Whether `seat`'s plane states its mount (D_MOUNT) and the seat is bound to no audience: no
/// public URL named the resource and the operator wrote none. No route of it that reads a caller's
/// credential is mounted then (data and upgrade paths alike).
pub(crate) fn unbound_resource(seat: &PortSeat) -> bool {
    seat.audience.is_none() && seat.driver.port().mount().is_some()
}

impl NativeDataRoute {
    /// The actual inventory this canonical route selects from after verification
    /// ([`PendingData::select`]); `None` when it selects nothing. A reconstructed inventory with
    /// equal entries is not the same authorization owner.
    pub fn inventory(&self) -> Option<&Arc<ResourceInventory>> {
        self.owners.inventory.as_ref()
    }

    /// Whether this route's plane selects resources for each request (it declares resource kinds,
    /// and binding retained their inventory). A route that selects none is admitted through the
    /// plane's own `request`: the key's grant of the member set or member it names is judged in the
    /// request walk, and money is admitted there.
    pub fn selects(&self) -> bool {
        self.owners.inventory.is_some()
    }

    /// The admission of `mounted` on `seat` under this configuration, or why the route is not
    /// mounted. Every reason is the operator's configuration (design C6); a route's class is never
    /// one. The record is the one its plane stated (`Mounted::record`): nothing is inferred.
    pub fn admission(
        seat: &PortSeat,
        mounted: &Mounted,
        offered: Offered,
    ) -> Result<(RouteRecord, Admission), NotMounted> {
        let record = &mounted.record;
        let offered = Offered {
            challenge_unresolved: record.mounted_challenge(seat.challenge_base()).is_err(),
            ..offered
        };
        let admission = super::admission_table::mounted(record, offered)?;
        Ok((record.clone(), admission))
    }

    /// How the listener plan mounts `mounted` on `seat`: the one decision the plan makes about a
    /// declared route. `chain_reads_its_credential`: some configured instance reads the route's
    /// credential (its own header's readers, else the data chain).
    /// Every route is mounted by its admission or left unmounted for a
    /// reason that is the operator's configuration, logged once and listed by the admin API.
    pub fn planned(
        seat: &PortSeat,
        mounted: &Mounted,
        chain_reads_its_credential: bool,
        upgrade_transport: bool,
        signature_verifier: bool,
    ) -> Planned {
        let record = &mounted.record;
        let offered = Offered {
            verifier_reads_header: chain_reads_its_credential,
            upgrade_transport,
            signature_verifier,
            // Core's ticket store is open exactly where the boot gave the instance a desk.
            ticket_store: seat.driver.ticket_desk().is_some(),
            challenge_unresolved: record.mounted_challenge(seat.challenge_base()).is_err(),
        };
        match super::admission_table::mounted(record, offered) {
            Err(why) => Planned::NotMounted(why),
            Ok(
                Admission::Walk
                | Admission::Selected
                | Admission::PrincipalOnly
                | Admission::Catalog
                | Admission::Optional,
            ) => Planned::Data,
            // A ticket route is bound like a data route: core's ticket verifier judges a
            // presented ticket inside the route's own preparation, and its chain judges a request
            // with none where the record also admits a principal. `mounted` above already left it
            // unmounted where no ticket store is open.
            Ok(Admission::Ticket) => Planned::Data,
            Ok(Admission::Upgrade) => Planned::Upgrade,
            // A public route is bound like a data route (its chain is never run: the listener
            // serves it by its admission) so no second mounting path exists.
            Ok(Admission::Public) => Planned::Data,
            // A plane's admin routes are mounted on the admin door by the admin plan.
            Ok(Admission::Operator) => Planned::Admin,
            // The table mounted it, so a signature verifier that covers and bounds its body is
            // configured (`offered.signature_verifier`, the answer of
            // `NativeSignedRoute::offered`): its whole path exists, and it is the signed class's.
            Ok(Admission::SignedIngress) => Planned::Signed,
            Ok(Admission::Internal) => Planned::NotMounted(NotMounted::Internal),
        }
    }

    /// Whether this path can admit `mounted` on `seat` at all, before any owner exists: the
    /// route-shape half of [`Self::bind`]. Err names what it lacks. A route this path cannot admit
    /// is never served unadmitted: the listener leaves it unmounted.
    ///
    /// This path owns every admission whose caller the route's chain verifies: a walk, a
    /// selection, a principal-only route, a catalog, and an optional route's request that presents
    /// a credential. A plane bound to an audience is served: a bearer that states an audience is
    /// judged on the head ([`refuse_foreign_audience`]). A credential core's issuer issued is
    /// judged by core alone ([`judge_by_core`]): admitted by the chain's built-in member `keys`
    /// for exactly the route's audience, refused anywhere else, never handed to an instance. A
    /// token core itself signed is verified by the chain's
    /// built-in member `keys` (`native_keys::judge`) where the chain names it, and refused by
    /// the bound-carrier scan ([`judge_sender`]) where it does not; it is never accepted unverified. A
    /// key-bound token is admitted only with its proof of possession proven for the request
    /// (`native_sender::judge`, in [`Self::prepare`]); unproven it is refused. A route with a hook bound is
    /// admitted exactly where its hooks run ([`Self::hooks_run`]): a route that selects no
    /// resource and verifies every caller by its chain, whether or not it opens a unit, and a
    /// catalog. Any other stays unmounted and says so; serving it unhooked would skip a policy
    /// the operator configured.
    ///
    /// `open_chain`: the route's chain is `[anonymous]` alone, so it never answers 401 and a
    /// challenge the route declares is never written: an unresolvable one is no reason to leave
    /// the route unmounted (no-auth serves every plane alike, with or without `public_url`).
    pub fn admits(
        _app: &App,
        seat: &PortSeat,
        mounted: &Mounted,
        open_chain: bool,
    ) -> Result<(), &'static str> {
        let record = &mounted.record;
        match admission_of(record) {
            Admission::Walk
            | Admission::Selected
            | Admission::PrincipalOnly
            | Admission::Catalog
            | Admission::Optional
            | Admission::Public
            // An upgrade request is admitted as any request is (owner decision 18): the same chain,
            // key, replay claim, unit and money on its head; its answer may be a 101.
            | Admission::Upgrade => {}

            // A ticket is core's own credential, judged by core's ticket verifier in this path's
            // preparation. Without a ticket store nothing could mint or redeem one: the route is
            // not mounted, never answered 401 forever.
            Admission::Ticket => {
                if seat.driver.ticket_desk().is_none() {
                    return Err(NotMounted::NoTicketStore.reason());
                }
            }
            Admission::SignedIngress => return Err(OTHER_PATH_SIGNED),
            Admission::Operator => return Err(OTHER_PATH_OPERATOR),
            Admission::Internal => return Err("an internal route is not on a listener"),
        }
        if mounted.effective != mounted.auth {
            return Err("the operator's auth choice for this route is not the route's own");
        }
        // A route whose record selects kinds is admitted only through its plane's selection; one
        // that selects none is admitted through the plane's `request`. That the plane implements
        // `select_resources` for a selecting route is the loader's rule (the record could not be
        // declared otherwise); plane 1.0 retired the fact bit that restated it.
        if seat.driver.has_hooks(mounted.route) {
            Self::hooks_run(record)?;
        }
        // The route's 401 must carry the challenge its protocol requires. A challenge that names
        // the public URL where the operator configured none, and the seat is bound to no resource
        // whose origin stands in for it (`PortSeat::challenge_base`), cannot be written: the route
        // is not mounted (design C6), it is never served with core's generic challenge in its place. A
        // chain that never answers 401 (`[anonymous]` alone) writes no challenge at all.
        if !open_chain && record.mounted_challenge(seat.challenge_base()).is_err() {
            return Err(NotMounted::NoPublicUrlForItsChallenge.reason());
        }
        // D6: a plane that states its mount (D_MOUNT) is one protected resource, and a route that
        // reads a caller's credential is served only bound to it. A seat bound to none (no public
        // URL names the resource, and the operator wrote no audience) leaves such a route
        // unmounted: it is never served admitting a plain key or a token for another resource.
        if !open_chain && unbound_resource(seat) && admission_of(record) != Admission::Public {
            return Err(NO_RESOURCE_FOR_ITS_MOUNT);
        }
        // A plane that states wire formats (wire protocols) walks the members its block declares: its
        // walk route is served only while its one walk holds a member (a plane whose block configures no
        // member has no active walk route). With none, the walk has nothing
        // to reach; the route is not mounted and a request to it is answered as one to no route.
        // D168: a route may explicitly state that it serves an empty walk, such as protocol
        // initialization with an empty catalogue. All the admission rules above still apply.
        if admission_of(record) == Admission::Walk
            && !seat.driver.port().protocols().is_empty()
            && !seat.request_routes.walks_any_member()
            && !seat.driver.port().route_serves_empty_walk(mounted.route)
        {
            return Err(NO_CONFIGURED_MEMBER);
        }
        Ok(())
    }

    /// Whether a route with a hook bound is served WITH its hook, by what its record says a served
    /// request is built from. Err names why it stays unmounted: a hook-bound route is never served
    /// unhooked.
    ///
    /// A request that opens a unit and selects no resource runs its hooks inside the session,
    /// after the key's grant of the walk is judged and before its money is asked
    /// (`plane_driver::port_serve`): a refusing hook has spoken before any unit is opened. A
    /// route that opens no unit and verifies every caller by its chain runs them the same way,
    /// under the verified request itself ([`Self::hook_invocation`]): the same hooks, in the same
    /// order, shown the same facts, a refusing hook answering at its own status; there is no
    /// money to ask after them. A catalog runs no session and reaches no upstream: no hook is
    /// bound to a listing (v1.5.5 listed members with hooks configured), and it is served as it
    /// is without one.
    ///
    /// A route that admits a caller who presents nothing (public, or optional) stays unmounted
    /// with a hook bound: such a request has no verified caller for a hook to be called under.
    pub fn hooks_run(record: &RouteRecord) -> Result<(), &'static str> {
        use super::admission_table::{plan_of, Authority, VerifyBy};
        let admission = admission_of(record);
        // A selected request runs under its descriptor's authority alone
        // (`NativeDataEffectGate::hooks_allowed`): its hooks would never be called, whether
        // or not the route opens a unit.
        if admission == Admission::Selected {
            return Err(
                "a route with a hook bound whose plane selects resources is not served: a selected request runs no hook",
            );
        }
        let Some(sequence) = plan_of(record) else {
            return Err("a route with a hook bound is not served by the native data path");
        };
        match sequence.serves {
            Authority::Walk | Authority::Billed | Authority::Catalog => Ok(()),
            // No unit, and every request verified by the route's chain: the hooks run under
            // the verified request.
            Authority::Unbilled if sequence.verify == VerifyBy::Chain => Ok(()),
            Authority::Unbilled | Authority::Public => Err(
                "a route with a hook bound that admits a caller who presents no credential is not served: such a request has no verified caller to run a hook under",
            ),
            Authority::Upgrade | Authority::Operator => {
                Err("a route with a hook bound is not served by the native data path")
            }
        }
    }

    /// The invocation a verified request on a route that opens no unit runs its hooks under.
    /// `Ok(None)`: no hook is bound to `route` on `seat`, and the request pays nothing for the
    /// feature (no number is minted, nothing is registered, the session is handed no
    /// invocation). `Ok(Some)`: the request is registered under its verified key for the
    /// lifetime of the returned owner; its context goes to the session as its invocation.
    ///
    /// The invocation hears hooks and allows nothing else: no effect, no nested unit, and no
    /// money can be asked under it (`UnitRecords::admitted_unbilled`).
    ///
    /// # Errors
    /// The seat is not this route's, the route moves money (its hooks run inside its pending
    /// admission), the request is cancelled or past its deadline, or it cannot be registered.
    /// The request is then not served: a hook-bound route is never served unhooked.
    pub fn hook_invocation(
        &self,
        seat: &PortSeat,
        route: u32,
        authorization: &DataAuthorization,
    ) -> Result<Option<UnbilledInvocation>, DataRefused> {
        if !seat.driver.caller().same_incarnation(&self.caller)
            || !std::ptr::eq(&*authorization.route, self)
        {
            return Err(DataRefused::Binding);
        }
        if !seat.driver.has_hooks(route) || self.admission == Admission::Catalog {
            return Ok(None);
        }
        if self.billed() {
            return Err(DataRefused::Binding);
        }
        let live_at = authorization
            .binding
            .check_live_now()
            .map_err(|_| DataRefused::Cancelled)?;
        if live_at >= authorization.deadline {
            return Err(DataRefused::Cancelled);
        }
        let records = Arc::new(crate::plane_driver::port_hooks::HookRecords::default());
        let gate = Arc::new(NativeDataEffectGate::unbilled(
            authorization.binding.clone(),
            authorization.deadline,
            Arc::clone(&records),
        ));
        let unit = self.owners.keys.mint();
        let units = self.owners.generation.core().units();
        let record = units
            .admitted_unbilled(
                unit.get(),
                &self.caller,
                crate::host_units::UnitRecord {
                    principal: Some(authorization.key.clone()),
                    depth: 0,
                    delegate: authorization.delegate_shared(),
                },
                Some(gate),
            )
            .ok_or(DataRefused::Unit)?;
        let context = match InvocationContext::new(
            self.owners.generation.clone(),
            self.caller.clone(),
            unit.get(),
        ) {
            Ok(context) => context,
            Err(_) => {
                units.ended_if_record(unit.get(), &record);
                return Err(DataRefused::Unit);
            }
        };
        Ok(Some(UnbilledInvocation {
            registration: Registration { context },
            records,
        }))
    }

    pub fn bind(
        app: &App,
        seat: &PortSeat,
        binding: Arc<RouteBinding>,
        owners: DataRouteOwners,
    ) -> Result<Arc<Self>, DataRefused> {
        let RouteTarget::Plane(target) = binding.target() else {
            return Err(DataRefused::Unsupported);
        };
        let mounted = target.mounted();
        let open = owners.chain.is_open();
        if Self::admits(app, seat, mounted, open).is_err() || !owners.chain.is_data() {
            return Err(DataRefused::Unsupported);
        }
        let record = mounted.record.clone();
        // The challenge of this route's 401, with the plane instance's public URL written in:
        // once, here, where the route is mounted on its listener. `admits` above already refused
        // a challenge that cannot be resolved, except on a chain that never answers 401.
        let plane_challenge = match record.mounted_challenge(seat.challenge_base()) {
            Ok(challenge) => challenge,
            Err(_) if open => None,
            Err(_) => return Err(DataRefused::Unsupported),
        };
        // KA-F9/F45: a chain instance that states its own challenge (D_CHALLENGE) answers the
        // route's 401 with it; else core's own where the chain names `keys` (the core-issuer
        // design s3); the plane's route challenge stays only where neither does.
        let challenge = super::native_keys::route_challenge(
            owners.chain.challenge().filter(|_| !open),
            owners.chain.admits_keys(),
            app.public_url.as_deref(),
            seat.public_url(),
            seat.audience.as_deref(),
            plane_challenge,
        )
        // CORE-SERVE-PRM: a route of a seat bound to a resource under its public URL whose plane
        // states no challenge is answered with core's, naming the metadata document core serves
        // for that resource (`resource_metadata`), never with the generic one: the resource is
        // core's binding (D6), so a plane need not restate it. A chain that never answers 401
        // writes none.
        .or_else(|| {
            if open {
                None
            } else {
                super::resource_metadata::challenge(seat.challenge_base(), seat.audience.as_deref())
            }
        });
        if !seat.driver.caller().same_incarnation(target.caller())
            || !Arc::ptr_eq(seat.driver.core(), owners.generation.core())
            || !seat
                .driver
                .routes()
                .data
                .iter()
                .chain(seat.driver.routes().upgrade.iter())
                .any(|route| route == mounted)
            // A route selects exactly when it declares resource kinds, from its own inventory.
            || mounted.resource_kinds.is_empty() != owners.inventory.is_none()
            || owners.inventory.as_ref().is_some_and(|inventory| {
                inventory.instance() != target.caller().incarnation()
                    || inventory.epoch() != owners.chain.epoch()
            })
            || !owners.chain.matches_names(target.auth_instances())
        {
            return Err(DataRefused::Binding);
        }
        let admission = admission_of(&record);
        // The desk is the seat's own: the one its plane's I_ISSUE_FOR_RESOURCE is bound through. `admits` above
        // refused a ticket route on a seat with none.
        let ticket = seat.driver.ticket_desk().cloned();
        if ticket
            .as_ref()
            .is_some_and(|desk| desk.instance() != seat.who.instance)
        {
            return Err(DataRefused::Binding);
        }
        // What the seat's gate consumes (BYOK B5, the ONE derivation): the chain's readers, and core's ticket verifier
        // where the seat's desk is open (it reads `authorization`).
        let withheld = withheld_on_seat(&owners.chain, ticket.is_some());
        Ok(Arc::new(Self {
            ticket,
            root_term: seat.driver.root_term().map(Arc::from),
            caller: target.caller().clone(),
            binding,
            owners,
            cost: Arc::clone(&app.cost),
            withheld_names: super::native_chain::HeaderNames::of(
                withheld.iter().map(|carrier| &**carrier),
            ),
            withheld,
            audience: seat.audience.as_deref().map(Arc::from),
            public_url: seat.public_url().map(Arc::from),
            challenge,
            record,
            admission,
        }))
    }

    /// The URL whose origin a proof of possession on this route must name (RFC 9449 s4.3 (9)): where the
    /// request was received, core's public URL. An audience (RFC 8707) names the resource, and its
    /// origin can differ; it is stated only where no public URL is configured.
    pub(crate) fn proof_url(&self) -> Option<&str> {
        self.public_url.as_deref().or(self.audience.as_deref())
    }

    /// The route token this completion was bound to.
    pub fn binding(&self) -> &Arc<RouteBinding> {
        &self.binding
    }

    /// Whether a request on this route must present a credential to be verified: its admission
    /// runs the chain on every request, the chain admits no caller that presents nothing, and
    /// every member of the chain states the header its credential arrives in (so a head with
    /// none of them cannot be verified by any member).
    /// The listener answers a head that presents none without taking its body.
    pub fn requires_credential(&self) -> bool {
        matches!(
            self.admission,
            Admission::Walk | Admission::Selected | Admission::PrincipalOnly | Admission::Catalog
        ) && !self.owners.chain.admits_anonymous()
            && self.owners.chain.reads_only_declared_headers()
    }

    /// The route's record, as bound.
    pub fn record(&self) -> &RouteRecord {
        &self.record
    }

    /// Approve's kind half (architecture rule 7, deny by default): whether `key` holds a grant of a
    /// kind this route names ([`super::native_keys::holds_record_scope`]), or, on a listing other
    /// planes declare too, of one of their walk kinds (each of them lists that kind's members on
    /// this one line). One rule for every route, listings included: a key that holds none is
    /// refused 403 before the plane is asked anything. On a walked route that names a kind, a
    /// key whose list of the seat's kind names no item the walk holds is refused the same way
    /// (DESIGN-REFINE GS-1, [`RequestRoutes::names_a_held_item`]): no request on it can reach
    /// anything, so its shape is never judged first.
    /// On a walk route whose seat walks a Caller-source member set, a key whose caller-credential
    /// grant names one of those sets passes both halves (BYOK K1): that grant is the one the set is
    /// reached under ([`RequestRoutes::reaches_a_caller_set`]), and the walk admits it to that set alone.
    pub(crate) fn holds_scope(&self, key: &VirtualKey) -> bool {
        // KC3: judged at most once per call, whichever half asks first.
        let reached = std::cell::OnceCell::new();
        let caller = || {
            *reached.get_or_init(|| {
                self.admission == Admission::Walk && self.owners.routes.reaches_a_caller_set(key)
            })
        };
        (super::native_keys::holds_record_scope(&self.record, key)
            || crate::plane_grants::grant::holds_any_kind(key, &self.owners.listing_kinds)
            || caller())
            && (self.admission != Admission::Walk
                || self.record.scope.is_none()
                || self.owners.routes.names_a_held_item(key)
                || caller())
    }

    /// Approve's reach half (DESIGN-REFINE GS-1): on a walk route, whether `key` may call some
    /// name the route's seat serves ([`RequestRoutes::reaches_any`]). A key whose grant of the
    /// seat's kind lists only names the seat does not serve reaches nothing the walk could admit,
    /// so it is refused 403 before the plane or the transport judges the request's shape. A
    /// listing shows such a key its own list, and any other admission names no walk: neither is
    /// judged by reach.
    pub(crate) fn reaches(&self, key: &VirtualKey) -> bool {
        self.admission != Admission::Walk
            || self.owners.routes.reaches_any(key)
            || self.owners.routes.reaches_a_caller_set(key)
    }

    /// The `WWW-Authenticate` text of this route's 401: its record's challenge with the plane
    /// instance's public URL written in at bind, or `None` for core's generic one.
    pub fn challenge(&self) -> Option<&str> {
        self.challenge.as_deref()
    }

    /// The route's admission, as bound.
    pub fn route_admission(&self) -> Admission {
        self.admission
    }

    /// Whether money moves on this route. One where none does is answered by the "verified, not
    /// billed" authority ([`DataAuthorization`] completed with no allocation), except a walk, which
    /// is served on a counted unit (`admission_table::plan_charged`).
    pub fn billed(&self) -> bool {
        self.record.money == Money::Unit
    }

    /// The carriers every request on this route withholds from the plane.
    pub fn withheld(&self) -> &Arc<[Box<str>]> {
        &self.withheld
    }

    /// Consumes the original physical preparation latch, then verifies the credential. Nothing of
    /// the request is lent to the plane here: only a verified [`PendingData`] lends it, for
    /// selection ([`PendingData::lend_selection`]). Root retains the completion owner for the
    /// exact authorization or denied result.
    pub async fn prepare(
        self: &Arc<Self>,
        preparation: DataPreparation,
        cx: CallCx,
    ) -> Result<PendingData, DataPreparationFailed> {
        // The ledger rows the chain's instances state while they verify the credential are kept for
        // this request and adopted by its unit when it registers, so they post to its principal.
        let ledger = cx.ledger.is_none().then(|| {
            busbar_ports::ledger::preparing(self.owners.generation.core().units().ledger().cloned())
        });
        let cx = CallCx {
            ledger: ledger.as_ref().map_or(cx.ledger, |ledger| ledger.key()),
            ..cx
        };
        // A ticket route: core's ticket verifier judges the head first. The chain below runs
        // only for a request that presents no ticket, on a route whose record also admits a
        // principal; a presented ticket that is refused never reaches it.
        // A holder's data route (`CALLER_HOLDER`) with a desk: a credential core issued for THIS
        // route's resource is the first step of its chain ([`super::native_ticket::NativeTicketVerifier::verify_issued`]);
        // with no desk (no ticket store or signing key) the chain alone judges it, principal-only.
        let step = if self.admission == Admission::Ticket {
            Some(false)
        } else if self.ticket.is_some() && holds_issued(&self.record) {
            Some(true)
        } else {
            None
        };
        let preparation = match step {
            Some(issued) => match self.prepare_ticket(preparation, cx, issued).await {
                TicketStep::Chain(preparation) => preparation,
                TicketStep::Judged(judged) => {
                    return judged.map(|pending| PendingData { ledger, ..pending })
                }
            },
            None => preparation,
        };
        let binding = preparation.binding().clone();
        let result = async {
            // One reading for this step's two deadlines: the binding's own and the call's. No lock
            // and no await sits between the reading and the second check.
            let live_at = binding
                .check_live_now()
                .map_err(|_| DataRefused::Cancelled)?;
            if !Arc::ptr_eq(binding.route(), &self.binding)
                || cx.request_id != binding.invocation().request_id().get()
                || binding.deadline().is_some_and(|at| cx.deadline > at)
                || live_at >= cx.deadline
            {
                return Err(DataRefused::Binding);
            }
            let snapshot = binding.snapshot().map_err(|_| DataRefused::Capacity)?;
            if !snapshot.request().same_request(binding.request()) {
                return Err(DataRefused::Binding);
            }
            let chain = &self.owners.chain;
            let audience = self.audience.as_deref();
            // The seat's stored answer (BYOK B5a): its ticket verifier reads `authorization` where its desk is open.
            let authorization = self.withheld_names.contains("authorization");
            // The sender constraint first ([`judge_sender`]). A chain that names `keys` lets a
            // core-signed token through to core's own verifier below.
            // The head is read once ([`super::native_keys::HeadCredentials`]) and every judge below
            // reads those lines.
            let (head, proven) = judge_sender(
                binding.app(),
                snapshot,
                chain,
                None,
                self.proof_url(),
                chain.admits_keys(),
                authorization,
            )
            .await?;
            if let Some(audience) = audience {
                refuse_foreign_audience(&head, chain, authorization, audience)?;
            }
            // The engine's own credentials, judged by the engine alone ([`judge_by_core`]): no
            // instance of the chain is handed one.
            let judged = judge_by_core(binding.app(), chain, cx, &head, proven, audience).await?;
            drop(head);
            let snapshot = match judged {
                CoreJudged::Admitted(prepared) => {
                    binding.check_live().map_err(|_| DataRefused::Cancelled)?;
                    return Ok(prepared);
                }
                CoreJudged::Chain(snapshot) => snapshot,
            };
            let now_s = snapshot.now_s();
            let prepared = chain
                .prepare_snapshot(cx, snapshot)
                .await
                .map_err(|_| DataRefused::Unavailable)?;
            binding.check_live().map_err(|_| DataRefused::Cancelled)?;
            let NativePreparedAnswer::Identity(prepared) = prepared else {
                return Err(DataRefused::Credential);
            };
            // KA-F3..F7: the verifying instance's verdict facts. A stated audience must be the
            // route's exactly (compared as opaque text) and a stated standing must not have
            // ended; the one 401 either way. An instance that states no audience is still held
            // to the head's audience pre-filter above until every verifier states its facts.
            let identity = prepared.identity();
            let facts = super::verdict_facts::VerdictFacts {
                audience: identity.audience(),
                bound: identity.bound(),
                live_until_s: identity.live_until_s(),
            };
            let judged_audience = audience.filter(|_| facts.audience.is_some());
            super::verdict_facts::judge(&facts, judged_audience, now_s)
                .map_err(|_| DataRefused::Credential)?;
            Ok(prepared)
        }
        .await;
        match result {
            Ok(prepared) => Ok(PendingData {
                preparation,
                route: self.clone(),
                selected: None,
                prepared,
                deadline: cx.deadline,
                ledger,
            }),
            Err(reason) => Err(preparation_failed(
                preparation,
                self.clone(),
                None,
                None,
                reason,
            )),
        }
    }

    /// Step 2 of a ticket route (`VerifyBy::TicketOrChain`): the head is judged by core's ticket
    /// verifier at the desk of the route's plane instance. No instance of the chain is run and
    /// nothing of the request is lent to anyone.
    ///
    /// * A ticket, alone on the head, that the desk admits: the request is verified as the
    ///   ticket's subject under its issuer's governed key as that key stands now
    ///   ([`NativeChain::ticket_identity`]). The ticket is spent: it admits this one request.
    /// * A ticket the desk refuses (spent, expired, another door or instance, its issuer no
    ///   longer standing, presented beside another credential): the one 401. A store that could
    ///   not answer: 503. Neither falls through to the chain.
    /// * No ticket: the chain judges the request where the record also admits a principal
    ///   ([`TicketStep::Chain`]); where it admits a ticket alone, nobody does (the one 401).
    ///
    /// `issued`: the route is a holder's data route and this is the issued-credential step of its
    /// chain: the ticket must also be issued for a resource of THIS route (its scope kinds, or the
    /// plane's root term on a scope-none route; [`super::native_ticket::NativeTicketVerifier::verify_issued`]), and no
    /// ticket on the head leaves the request to the chain.
    async fn prepare_ticket(
        self: &Arc<Self>,
        preparation: DataPreparation,
        cx: CallCx,
        issued: bool,
    ) -> TicketStep {
        let binding = preparation.binding().clone();
        let judged = async {
            // A ticket route bound with no desk admits nobody: it is never served by its chain
            // in the ticket's place.
            let Some(desk) = self.ticket.as_ref() else {
                return Err(DataRefused::Unsupported);
            };
            // The same binding and deadline checks as the chain's preparation, on one reading.
            let live_at = binding
                .check_live_now()
                .map_err(|_| DataRefused::Cancelled)?;
            if !Arc::ptr_eq(binding.route(), &self.binding)
                || cx.request_id != binding.invocation().request_id().get()
                || binding.deadline().is_some_and(|at| cx.deadline > at)
                || live_at >= cx.deadline
            {
                return Err(DataRefused::Binding);
            }
            let snapshot = binding.snapshot().map_err(|_| DataRefused::Capacity)?;
            if !snapshot.request().same_request(binding.request()) {
                return Err(DataRefused::Binding);
            }
            let verifier = desk.verifier();
            match verifier.presented(snapshot.headers()) {
                TicketPresented::NoTicket => return Ok(None),
                // A ticket beside a credential in another carrier this route reads: which one
                // the caller means cannot be said, and the ticket is not spent on a guess.
                TicketPresented::Ticket(_)
                    if snapshot.headers().any(|(name, _)| {
                        !name.eq_ignore_ascii_case("authorization")
                            && self.withheld_names.contains(name)
                    }) =>
                {
                    tracing::info!(reason = TicketRefused::Ambiguous.reason(), "ticket refused");
                    return Err(DataRefused::Credential);
                }
                // The verifier refuses a ticket beside another `authorization` line itself.
                TicketPresented::Ticket(_) | TicketPresented::Ambiguous => {}
            }
            // The one place the ticket is spent. The verifier re-asks the issuer's standing and
            // answers the standing key.
            let judged = if issued {
                verifier
                    .verify_issued(
                        &self.record,
                        self.root_term.as_deref(),
                        snapshot.headers(),
                        snapshot.now_s(),
                    )
                    .await
            } else {
                verifier
                    .verify(&self.record, snapshot.headers(), snapshot.now_s())
                    .await
            };
            binding.check_live().map_err(|_| DataRefused::Cancelled)?;
            match judged {
                TicketJudged::NoTicket => Ok(None),
                // The store could not answer: not a denial (503, never 401).
                TicketJudged::Refused(TicketRefused::Unavailable) => Err(DataRefused::Unavailable),
                TicketJudged::Refused(
                    TicketRefused::RouteTakesNoTicket
                    | TicketRefused::Ambiguous
                    | TicketRefused::Invalid
                    | TicketRefused::Expired
                    | TicketRefused::Replayed,
                ) => Err(DataRefused::Credential),
                TicketJudged::Admitted(verified) => {
                    // Admitted at this route's own plane instance, or not at all.
                    if verified.instance() != desk.instance() {
                        return Err(DataRefused::Binding);
                    }
                    Ok(Some(
                        self.owners.chain.ticket_identity(cx, snapshot, &verified),
                    ))
                }
            }
        }
        .await;
        match judged {
            Ok(Some(prepared)) => TicketStep::Judged(Ok(PendingData {
                preparation,
                route: self.clone(),
                selected: None,
                prepared,
                deadline: cx.deadline,
                ledger: None,
            })),
            Ok(None) if self.record.who.has(Who::PRINCIPAL) => TicketStep::Chain(preparation),
            // The record admits a ticket alone and none is presented: nobody verifies the caller.
            Ok(None) => TicketStep::Judged(Err(preparation_failed(
                preparation,
                self.clone(),
                None,
                None,
                DataRefused::Credential,
            ))),
            Err(reason) => TicketStep::Judged(Err(preparation_failed(
                preparation,
                self.clone(),
                None,
                None,
                reason,
            ))),
        }
    }
}

/// What a ticket route's first step leaves ([`NativeDataRoute::prepare_ticket`]).
enum TicketStep {
    /// No ticket is presented and the record also admits a principal: the route's chain judges
    /// the request, with the preparation it was not spent on.
    Chain(DataPreparation),
    /// The request was judged here: admitted by its ticket, or refused.
    Judged(Result<PendingData, DataPreparationFailed>),
}

/// The governed key a verified identity is admitted as, valid at `now` (enabled, not deleted, not
/// expired): the key the identity's provider and groups earn through the role bindings. The
/// principal `anonymous` earns its key the same way, from `role_bindings.anonymous`: it has no
/// built-in key, so an open relay reaches what its binding grants and is limited by the group its
/// binding names. No binding, no key: the caller is not verified. DATA and the upgrade route both
/// use it.
pub(crate) fn governed_key(
    app: &App,
    prepared: &PreparedNativeIdentity,
    chain: &NativeChain,
    now: u64,
) -> Result<Arc<VirtualKey>, DataRefused> {
    // A request a core ticket admitted: the issuer's key, already judged as it stands now by the
    // ticket verifier, judged again here at the gate's own reading. No role binding grants it
    // anything, and it is never the anonymous principal.
    if let Some(key) = prepared.ticket_key() {
        return if key.deleted_at.is_some()
            || key.expires_at.is_some_and(|until| now >= until)
            || !key.enabled
        {
            Err(DataRefused::Policy)
        } else {
            Ok(Arc::clone(key))
        };
    }
    // The anonymous principal exists only on a chain that names `anonymous`.
    if prepared.is_anonymous() && !chain.admits_anonymous() {
        return Err(DataRefused::Binding);
    }
    // A caller whose core-signed token `keys` verified is admitted as that token's own key, as
    // it stands now (unexpired, its audience this route's, not revoked, held, rotated, deleted
    // or disabled): no role binding grants it anything. It exists only on a chain naming `keys`.
    if let Some(core) = prepared.core_key() {
        if !chain.admits_keys() {
            return Err(DataRefused::Binding);
        }
        return core.standing_in(app, now);
    }
    // A caller whose credential core's issuer answered live (`keys` admitted it): its scopes are
    // the roles it asserts under the reserved provider name, granted exactly as a provider's roles
    // are, through `role_bindings.<issuer>`. A scope nothing binds confers nothing: the caller is
    // verified and holds no grant (403). It exists only on a chain naming `keys`.
    if let Some(issued) = prepared.issued() {
        if !chain.admits_keys() {
            return Err(DataRefused::Binding);
        }
        return app
            .bound_key(super::native_chain::ISSUED, issued.subject(), move || {
                issued.scopes.iter().map(String::as_str)
            })
            .ok_or(DataRefused::Scope);
    }
    // A caller an instance verified by a credential core issued (an operator-granted issued kind,
    // a credential core minted for a key): admitted as the governed key that
    // owns the credential, as it stands now, exactly like that key's own bearer token (its grants,
    // its group, its budgets, and its sealed records). No role binding grants it anything; a
    // credential no live key owns admits nothing.
    if let Some(kind) = prepared.issued_kind() {
        let gov = app.governance.as_deref().ok_or(DataRefused::Policy)?;
        let (key, credential) = gov
            .lookup_credential(kind, prepared.identity().subject())
            .ok_or(DataRefused::Policy)?;
        if key.deleted_at.is_some()
            || crate::governance::key_row_expired(&key, now)
            || !credential.meta.is_live(now)
            || gov.is_revoked_at(&key.id, now)
        {
            return Err(DataRefused::Policy);
        }
        if !key.enabled {
            return Err(DataRefused::Disabled);
        }
        return Ok(key);
    }
    let identity = prepared.identity();
    // A verified identity whose roles earn no key holds no grant (owner rule 42): 403
    // `insufficient_scope`, as a core-issued token's unbound scope is above. The anonymous
    // principal presented nothing to verify, so it is still the one 401.
    let no_grant = if prepared.is_anonymous() {
        DataRefused::Policy
    } else {
        DataRefused::Scope
    };
    // The provider of the anonymous principal is the member that named it: `anonymous`, so its
    // binding is `role_bindings.anonymous`. The key is the one `resolve_identity_from_bindings`
    // synthesizes for this identity (no display name, its groups as roles, in order); an identity
    // it binds no key for earns nothing there whatever `admits_ungoverned` says, nor here.
    let resolved = app
        .bound_key(prepared.provider(), identity.subject(), move || {
            identity.groups()
        })
        .ok_or(no_grant)?;
    // Deleted or past its stored expiry: the identity earns no key, so the caller is not verified
    // (the one 401). Disabled: a verified caller whose key the operator switched off (403).
    if resolved.deleted_at.is_some() || resolved.expires_at.is_some_and(|until| now >= until) {
        return Err(DataRefused::Policy);
    }
    if !resolved.enabled {
        return Err(DataRefused::Disabled);
    }
    Ok(resolved)
}

/// The audience check of a plane bound to one (a plane's `canonical_uri`, RFC 8707), on the head and
/// before any verifier runs, exactly as the request path it replaces judged it (`auth/mod.rs`,
/// the `audience::Binding` match): a bearer must be bound to this plane. A JWT whose `aud` names
/// the plane goes on to the chain, which still verifies it. A JWT minted for another resource or
/// for none, and a credential that states no audience at all (an opaque key), are refused as any
/// bad credential is: on an audience-bound plane an unbound credential is never enough. A token
/// core minted is judged by its verifier, which has the signature and the claims. Every
/// carrier the chain reads is scanned, as the request path judged its carried credential
/// (`auth::carried_credential`): the bearer on `authorization`, and the value of every header a
/// chain instance reads (its header D_CARRIER), so a plain key or a foreign token is never admitted
/// by moving it to another carrier. Every occurrence is scanned, not a decoy first one.
/// `authorization`: whether the gate of the SEAT the head is judged on consumes `authorization` (its stored set,
/// BYOK B5a: a seat whose ticket desk is open reads it though its chain does not); where it does not, a
/// caller's own key may ride the field and it is not scanned.
pub(crate) fn refuse_foreign_audience(
    head: &super::native_keys::HeadCredentials,
    chain: &NativeChain,
    authorization: bool,
    audience: &str,
) -> Result<(), DataRefused> {
    // An open chain reads no credential, so there is none to bind.
    if chain.is_open() {
        return Ok(());
    }
    for line in head.credentials() {
        // `authorization` is scanned where the seat's gate consumes it (BYOK B5/B5a: the seat's one stored
        // set); a seat that reads none never admits through it, and a caller's own key may ride it there.
        if line.authorization && !authorization {
            continue;
        }
        let token = if line.authorization {
            let Ok(value) = std::str::from_utf8(line.value) else {
                continue;
            };
            let Some((scheme, token)) = value.split_once(' ') else {
                continue;
            };
            if !scheme.eq_ignore_ascii_case("Bearer") {
                continue;
            }
            token
        } else {
            // A carrier the chain reads. An empty line presents nothing; a value that is not
            // text states no audience at all.
            if line.value.is_empty() {
                continue;
            }
            let Ok(value) = std::str::from_utf8(line.value) else {
                return Err(DataRefused::Credential);
            };
            value
        };
        match super::audience::inspect_bearer(token.trim(), audience) {
            super::audience::Binding::Mismatch | super::audience::Binding::Opaque => {
                return Err(DataRefused::Credential)
            }
            super::audience::Binding::Bound | super::audience::Binding::Deferred => {}
        }
    }
    Ok(())
}

/// The sender constraint of one request (`native_sender::judge`), judged the one way at
/// every native site a chain verifies a head on: a plane's data and upgrade routes, the unrouted
/// judgement and a keyed core route. A bound token presented as a bearer is refused; a
/// proof-of-possession presentation goes on only when its proof of possession is proven for this request at
/// `proof_url` (the origin of the URL the request was received at, and the path as received), and
/// then as the head's one credential, restated as a bearer; an unbound head is scanned by
/// [`scan_bound_carriers`], which also refuses a core-signed token unless
/// `core_tokens_verified` (the caller hands a core-signed token to core's own verifier,
/// `native_keys::judge`). A sender-constrained presentation is never accepted unproven. Answers
/// the head everything after judges, read once ([`super::native_keys::HeadCredentials`]: the
/// restated head of a proven presentation is read again, never judged by the lines it replaced),
/// and, for a proven presentation, what core's issuer asserts about its grant: that credential is
/// core's alone to admit ([`judge_by_core`]), never a chain instance's.
/// `authorization`: whether the gate of the seat the head is judged on consumes `authorization` (its stored set, BYOK
/// B5a; [`refuse_foreign_audience`]).
pub(crate) async fn judge_sender(
    app: &App,
    snapshot: Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>,
    chain: &NativeChain,
    // Retired (1.6.0, D_ROUTE_CRED_HEADER is gone): every caller passes `None`; the carriers are
    // the chain's own (D_CARRIER). Kept only until the callers outside this file drop it.
    _cred_header: Option<&str>,
    proof_url: Option<&str>,
    core_tokens_verified: bool,
    authorization: bool,
) -> Result<
    (
        super::native_keys::HeadCredentials,
        Option<crate::issuer::seam::Issued>,
    ),
    DataRefused,
> {
    let head = super::native_keys::HeadCredentials::read(snapshot, chain)?;
    match super::native_sender::judge(app, &head, chain, None, proof_url).await? {
        super::native_sender::Sender::Proven(proven, issued) => {
            drop(head);
            let head = super::native_keys::HeadCredentials::read(proven, chain)?;
            Ok((head, Some(issued)))
        }
        super::native_sender::Sender::Unconstrained => {
            scan_bound_carriers(&head, chain, authorization, !core_tokens_verified)?;
            Ok((head, None))
        }
    }
}

/// What core decided about a head before any chain instance runs ([`judge_by_core`]).
pub(crate) enum CoreJudged {
    /// Core admitted the caller: a core-signed token `keys` verified, or a credential core's
    /// issuer answered live for the route, which `keys` admitted.
    Admitted(Arc<PreparedNativeIdentity>),
    /// Core issued nothing the head presents: the chain's instances judge it.
    Chain(Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>),
}

/// Core's own credentials on a head, judged by core alone and before any chain instance, on a
/// route bound to `audience` (none on a core route or no route): a core-signed token
/// (`native_keys::judge`), then a credential core's issuer issued, either the grant of a
/// proof-of-possession presentation already proven (`proven`, [`judge_sender`]) or a bearer the issuer answers for
/// (`native_keys::issued`). Such a credential is admitted only by the built-in member `keys`, for
/// exactly the route's audience (`native_keys::admit_issued`); otherwise it is the one 401 (or 503
/// when the issuer cannot answer). It is never handed to a chain instance.
pub(crate) async fn judge_by_core(
    app: &App,
    chain: &Arc<NativeChain>,
    cx: CallCx,
    head: &super::native_keys::HeadCredentials,
    proven: Option<crate::issuer::seam::Issued>,
    audience: Option<&str>,
) -> Result<CoreJudged, DataRefused> {
    let snapshot = head.snapshot();
    // The engine's own token, judged by the engine: verified under the governance of the
    // generation this request was admitted by, for the route's audience exactly (none, on a route
    // bound to none).
    if let Some(core) = super::native_keys::judge(
        head,
        chain,
        None,
        app.governance.as_deref(),
        audience,
        snapshot.now_s(),
    )? {
        return Ok(CoreJudged::Admitted(chain.core_identity(
            cx,
            Arc::clone(snapshot),
            core,
        )));
    }
    let issued = match proven {
        Some(issued) => Some(issued),
        None => super::native_keys::issued(app, head, chain, None).await?,
    };
    match issued {
        Some(issued) => {
            let issued = super::native_keys::admit_issued(issued, chain.admits_keys(), audience)?;
            Ok(CoreJudged::Admitted(chain.issued_identity(
                cx,
                Arc::clone(snapshot),
                issued,
            )))
        }
        None => Ok(CoreJudged::Chain(Arc::clone(snapshot))),
    }
}

/// The restrictive scan without its refusal of a core-signed token, on a head no sender-constraint
/// reading judged (the delegate surface): every sender-constrained presentation (the owner's proof
/// scheme, a token bound to a key) is still refused, on every occurrence of every carrier. Only a
/// data route's preparation proves a proof (`native_sender`); a presentation that reaches this
/// check unproven is never accepted.
/// `authorization`: as [`refuse_foreign_audience`], the seat's stored answer.
pub(crate) fn refuse_sender_bound(
    head: &super::native_keys::HeadCredentials,
    chain: &NativeChain,
    // Retired (1.6.0, D_ROUTE_CRED_HEADER is gone): every caller passes `None`; the carriers are
    // the chain's own (D_CARRIER). Kept only until the callers outside this file drop it.
    _cred_header: Option<&str>,
    authorization: bool,
) -> Result<(), DataRefused> {
    scan_bound_carriers(head, chain, authorization, false)
}

/// The restrictive scan of every credential carrier a native route reads (`authorization`, the
/// header carriers its instances declare, D_CARRIER), before any verifier runs: a sender-constrained
/// presentation (the owner's proof scheme, a key-bound token) is refused, and a core-signed token
/// where `refuse_core_signed` (a route whose chain does not name `keys`: no instance is ever handed
/// one). Every occurrence is scanned, not a decoy first bearer. A line that is not text is not
/// read here (the sender constraint counts it, the audience pre-filter refuses it on a carrier).
///
/// Whether a token is bound to a key is the owner's verdict on ITS LINE, stated by the owner's one
/// reading of the head ([`super::native_keys::HeadCredentials::ask_owner`]) and consumed here
/// line by line: the owner is never asked again, and the head's `Unbound` constraint answer is
/// never taken as any line's answer (designer ruling on CRED-ONCE, 2026-11-24). A token line the
/// owner stated no verdict for is refused, never read as unbound.
fn scan_bound_carriers(
    head: &super::native_keys::HeadCredentials,
    chain: &NativeChain,
    authorization: bool,
    refuse_core_signed: bool,
) -> Result<(), DataRefused> {
    // The open relay (`anonymous` alone) reads no credential, so no carrier is judged.
    if chain.is_open() {
        return Ok(());
    }
    for line in head.credentials() {
        // `authorization` is scanned where the seat's gate consumes it (BYOK B5/B5a: the seat's one stored
        // set); a seat that reads none never admits through it, and a caller's own key may ride it there.
        if line.authorization && !authorization {
            continue;
        }
        let Ok(value) = std::str::from_utf8(line.value) else {
            continue;
        };
        let token = if line.authorization {
            let Some((scheme, token)) = value.split_once(' ') else {
                continue;
            };
            if crate::issuer::seam::proof_scheme()
                .is_some_and(|proof| scheme.eq_ignore_ascii_case(proof))
            {
                return Err(DataRefused::Credential);
            }
            if !scheme.eq_ignore_ascii_case("Bearer") {
                continue;
            }
            token.trim()
        } else {
            value
        };
        if line.verdict != super::native_keys::Verdict::Unbound
            || (refuse_core_signed && crate::governance::delegate_token::is_core_signed(token))
        {
            return Err(DataRefused::Credential);
        }
    }
    Ok(())
}

/// A request whose credential verified, before key policy and its replay claim.
pub struct PendingData {
    preparation: DataPreparation,
    route: Arc<NativeDataRoute>,
    selected: Option<Arc<SelectedResources>>,
    prepared: Arc<PreparedNativeIdentity>,
    deadline: Instant,
    /// The ledger the verifying calls kept their rows on, adopted by the unit the request registers.
    ledger: Option<Arc<busbar_ports::ledger::OpenLedger>>,
}
impl PendingData {
    /// Lend the verified request to its plane's resource selector and keep what it selected:
    /// the only lending before the plane's `request`, and only after the credential verified.
    /// `selector` is lent the frozen request and the carriers it must withhold
    /// ([`crate::resource_admission::select_resources`]). A route that selects nothing is
    /// refused here: it is admitted with no selection.
    pub fn select(
        mut self,
        selector: impl FnOnce(
            &crate::resource_admission::FrozenRequest,
            &[Box<str>],
        ) -> crate::resource_admission::Selection,
    ) -> Result<Self, DataPreparationFailed> {
        let result = (|| {
            let RouteTarget::Plane(target) = self.route.binding.target() else {
                return Err(DataRefused::Binding);
            };
            let Some(inventory) = self.route.owners.inventory.as_ref() else {
                return Err(DataRefused::Binding);
            };
            if self.selected.is_some() {
                return Err(DataRefused::Binding);
            }
            let binding = self.preparation.binding();
            let frozen = crate::resource_admission::FrozenRequest::from_snapshot(
                binding.invocation(),
                target.mounted().route,
                Arc::clone(self.prepared.snapshot()),
            );
            let wire = selector(&frozen, self.route.withheld())
                .map_err(|_| DataRefused::Capacity)?
                .map_err(|_| DataRefused::Unavailable)?;
            let selected = inventory
                .select_wire(frozen, target.mounted(), &wire)
                .map_err(|_| DataRefused::Binding)?;
            if selected.invocation() != binding.invocation()
                || !Arc::ptr_eq(selected.inventory(), inventory)
                || !selected
                    .request()
                    .matches_snapshot(self.prepared.snapshot())
                || selected.request().route() != self.route.binding.line().route.rung
            {
                return Err(DataRefused::Binding);
            }
            // A credential core issued for one resource of a kind this route selects admits a
            // request that selects that value of that kind and no other: any other value, or none
            // of the kind, is the one 401 a credential issued for another resource gets at
            // admission, before the plane's request, before money and before any upstream byte.
            if let Some(resource) = self.prepared.issued_for() {
                if !super::native_ticket::issued_selection_admits(
                    resource,
                    &self.route.record.scope,
                    selected.scopes(),
                ) {
                    tracing::info!(
                        audit = "issued_member_refused",
                        route = self.route.binding.line().route.rung,
                        "issued credential refused: the request selects a resource it was not \
                         issued for"
                    );
                    return Err(DataRefused::Credential);
                }
            }
            Ok(selected)
        })();
        match result {
            Ok(selected) => {
                self.selected = Some(Arc::new(selected));
                Ok(self)
            }
            Err(reason) => Err(preparation_failed(
                self.preparation,
                self.route,
                None,
                Some(self.prepared),
                reason,
            )),
        }
    }

    /// The request's own input refused it (a body over the cap, request trailers), found while
    /// its body was read. The caller is verified by now, so the answer is that row, rendered by
    /// the route's plane; an unverified caller never reaches here and receives the one 401, so
    /// the order of the refusal table holds although the body arrived first.
    pub fn refuse_input(self, refusal: super::admission_table::Refusal) -> DataPreparationFailed {
        use super::admission_table::Refusal;
        let reason = match refusal {
            Refusal::BodyTooLarge => DataRefused::TooLarge,
            Refusal::Trailers => DataRefused::Trailers,
            // An upgrade request core refuses before any 101 (`listener_native_upgrade.rs`).
            Refusal::NotAnUpgrade => DataRefused::NotAnUpgrade,
            Refusal::NoUpgradeTransport => DataRefused::NoUpgradeTransport,
            // A head screened as presenting no credential that its chain nevertheless verified:
            // the screen was wrong, the body is gone, and a caller with a good credential must
            // not be told it is bad. The engine's fault: the request is cancelled, and it says so.
            Refusal::Unverified { .. } => {
                tracing::error!(
                    "a request answered on its head as unverifiable was then verified by its \
                     chain; cancelled"
                );
                DataRefused::Binding
            }
            // No other row is an input's own: nothing is answered, the request is cancelled.
            _ => DataRefused::Binding,
        };
        // Approve before the request's shape (DESIGN-REFINE GS-1, ONE-PATH step 3): a verified
        // caller whose key holds no grant of any kind the route names is refused for that (403),
        // not told how its body, its trailers or its upgrade request fell short. The same
        // judgement [`Self::complete`] makes, at the generation the request was admitted by; it
        // only ever turns one refusal into another. A refusal of the request's shape (its
        // trailers, its upgrade) is preceded by the reach half too, as `complete` precedes the
        // plane with it; a body over the cap is core's bound on what any verified caller may
        // send, met as the bytes arrive, and stays 413 to a key that holds the route's kind.
        let shape = matches!(
            reason,
            DataRefused::Trailers | DataRefused::NotAnUpgrade | DataRefused::NoUpgradeTransport
        );
        let reason = if reason.after_verification()
            && governed_key(
                self.preparation.binding().app(),
                &self.prepared,
                &self.route.owners.chain,
                crate::store::now(),
            )
            .is_ok_and(|key| !self.route.holds_scope(&key) || (shape && !self.route.reaches(&key)))
        {
            DataRefused::Scope
        } else {
            reason
        };
        preparation_failed(
            self.preparation,
            self.route,
            self.selected,
            Some(self.prepared),
            reason,
        )
    }

    /// Consumes the completion right before awaiting replay. Publication after this lease
    /// is not cancellation; reset/deadline and an uncertain replay still grant no effects.
    pub async fn complete(self) -> Result<DataAuthorization, DataPreparationFailed> {
        let binding = self.preparation.binding().clone();
        let result = async {
            // One reading for this step's two deadlines: the binding's own and the pending one.
            let live_at = binding
                .check_live_now()
                .map_err(|_| DataRefused::Cancelled)?;
            if live_at >= self.deadline {
                return Err(DataRefused::Cancelled);
            }
            // A selecting route is completed only with its selection; a route that selects
            // nothing never carries one.
            if self.route.selects() != self.selected.is_some() {
                return Err(DataRefused::Binding);
            }
            let mut key = None;
            let lease = binding
                .handle()
                .admit_current(binding.app(), binding.invocation(), |app| {
                    // A pass may be discarded and run again: each starts from a clean capture.
                    key = None;
                    let now = crate::store::now();
                    self.prepared.fresh(now).map_err(|_| DataRefused::Policy)?;
                    if !self.prepared.belongs_to(&self.route.owners.chain)
                        || self.selected.as_ref().is_some_and(|selected| {
                            !selected
                                .request()
                                .matches_snapshot(self.prepared.snapshot())
                                || selected.epoch() != self.route.owners.chain.epoch()
                        })
                        || app.config_generation.load(Ordering::Acquire)
                            != self.route.owners.chain.epoch()
                    {
                        return Err(DataRefused::Binding);
                    }
                    let resolved =
                        governed_key(app, &self.prepared, &self.route.owners.chain, now)?;
                    // Approve before the plane (ONE-PATH step 3, architecture rule 7): on every
                    // route whose record names a kind, a listing included, a key holding no grant
                    // of any of those kinds is refused here (403), before the plane is asked (or
                    // renders an empty list), whoever minted its credential and whatever audience
                    // the route is bound to. On a walk route, a key whose list names nothing the
                    // seat serves is refused here as well (GS-1: the grant before the plane sees
                    // the request). The name it may use is still judged by the selection and the
                    // walk.
                    if !self.route.holds_scope(&resolved) || !self.route.reaches(&resolved) {
                        return Err(DataRefused::Scope);
                    }
                    // With a selection the key's scope is judged against it here; with none, the
                    // request walk judges the key's grant of the member set or member the plane names
                    // (`RequestRoutes::scope_admits`), before any money.
                    if self
                        .selected
                        .as_ref()
                        .is_some_and(|selected| !selected.scope_allowed(&resolved))
                    {
                        return Err(DataRefused::Scope);
                    }
                    key = Some(resolved);
                    Ok(())
                })
                .map_err(|refusal| match refusal {
                    // Refused stale, the closure's last pass discarded: the stale answer.
                    crate::state::AdmissionRefusal::StaleGeneration => DataRefused::Policy,
                    crate::state::AdmissionRefusal::Policy(reason) => reason,
                })?;
            match self.prepared.claim_classified().await {
                super::native_admin::NativeReplayClaim::Claimed => {}
                super::native_admin::NativeReplayClaim::Duplicate => {
                    return Err(DataRefused::Replay)
                }
                super::native_admin::NativeReplayClaim::Unknown(_) => {
                    return Err(DataRefused::Unavailable);
                }
                super::native_admin::NativeReplayClaim::Inconsistent => {
                    return Err(DataRefused::Binding)
                }
            }
            // The replay claim above may have waited: a second reading is needed, and it is this
            // step's one reading for both deadlines.
            let live_at = binding
                .check_live_now()
                .map_err(|_| DataRefused::Cancelled)?;
            if live_at >= self.deadline {
                return Err(DataRefused::Cancelled);
            }
            Ok((lease, key.ok_or(DataRefused::Policy)?))
        }
        .await;
        let (lease, key) = match result {
            Ok(parts) => parts,
            Err(reason) => {
                return Err(preparation_failed(
                    self.preparation,
                    self.route,
                    self.selected,
                    Some(self.prepared),
                    reason,
                ))
            }
        };
        let preparation = self.preparation.authorize().map_err(|_| {
            DataPreparationFailed::Unknown(UnknownDataPreparation {
                _preparation: None,
                _prepared: Some(self.prepared.clone()),
                reason: DataRefused::Cancelled,
            })
        })?;
        // Issuance is an authenticated act: from here until this authorization is dropped (the
        // end of the request's serve) a ticket its plane mints for this subject is bound to this
        // key. Who is entered, and how, is [`issuing_seat`]'s rule.
        let issuing = self
            .route
            .ticket
            .as_ref()
            .zip(issuing_seat(&self.route, &self.prepared))
            .map(|(desk, delegated)| {
                let subject = self.prepared.identity().subject();
                if delegated {
                    desk.serving_delegate(subject, &key)
                } else {
                    desk.serving(subject, &key)
                }
            });
        Ok(DataAuthorization {
            _issuing: issuing,
            preparation,
            binding,
            route: self.route,
            selected: self.selected,
            prepared: self.prepared,
            lease,
            key,
            deadline: self.deadline,
            ledger: self.ledger,
        })
    }
}

/// How a request `prepared` on `route` is entered in its plane instance's ticket desk for the life
/// of its serve: `Some(false)` as a principal a ticket may be minted for, `Some(true)` as one
/// admitted on a delegated token (entered so that no mint for its subject, the root's key id, is
/// made while it is served: the ticket would redeem as the root's row), `None` not at all. Only a
/// principal its route's chain verified is entered: never a request a ticket admitted (a ticket
/// never mints the next one), nor the anonymous principal (every caller of an open relay shares
/// it: a ticket for it would name nobody), nor any where core's ticket store is shut. The one rule
/// for the seat ([`PendingData::complete`]) and for a request's right to issue as itself
/// ([`DataAuthorization::issues_as_itself`], [`NativeDataPending::issues_as_itself`]).
fn issuing_seat(route: &NativeDataRoute, prepared: &PreparedNativeIdentity) -> Option<bool> {
    (route.ticket.is_some() && prepared.ticket_key().is_none() && !prepared.is_anonymous()).then(
        || {
            prepared
                .core_key()
                .is_some_and(super::native_keys::CoreKey::delegated)
        },
    )
}

pub enum DataPreparationFailed {
    Denied(PreparedDataDenial),
    Unknown(UnknownDataPreparation),
}
impl std::fmt::Debug for DataPreparationFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPreparationFailed")
            .field("reason", &self.reason())
            .finish()
    }
}
impl DataPreparationFailed {
    pub fn reason(&self) -> DataRefused {
        match self {
            Self::Denied(denied) => denied.decision,
            Self::Unknown(unknown) => unknown.reason,
        }
    }
}

pub struct PreparedDataDenial {
    preparation: DataPreparationDenied,
    _route: Arc<NativeDataRoute>,
    _selected: Option<Arc<SelectedResources>>,
    _prepared: Option<Arc<PreparedNativeIdentity>>,
    decision: DataRefused,
}
impl PreparedDataDenial {
    pub(crate) fn preparation(&self) -> &DataPreparationDenied {
        &self.preparation
    }
    pub fn binding(&self) -> &Arc<RequestBinding> {
        self.preparation.binding()
    }
    pub fn decision(&self) -> DataRefused {
        self.decision
    }
}

pub struct UnknownDataPreparation {
    _preparation: Option<DataPreparation>,
    _prepared: Option<Arc<PreparedNativeIdentity>>,
    reason: DataRefused,
}

fn preparation_failed(
    preparation: DataPreparation,
    route: Arc<NativeDataRoute>,
    selected: Option<Arc<SelectedResources>>,
    prepared: Option<Arc<PreparedNativeIdentity>>,
    reason: DataRefused,
) -> DataPreparationFailed {
    // Every reason the refusal table answers keeps the right to that answer: a denial, a refusal
    // after verification, and a verifier that could not answer (503, never a cancelled request).
    if reason.refusal(false).is_some() {
        match preparation.deny() {
            Ok(preparation) => DataPreparationFailed::Denied(PreparedDataDenial {
                preparation,
                _route: route,
                _selected: selected,
                _prepared: prepared,
                decision: reason,
            }),
            Err(_) => DataPreparationFailed::Unknown(UnknownDataPreparation {
                _preparation: None,
                _prepared: prepared,
                reason: DataRefused::Cancelled,
            }),
        }
    } else {
        DataPreparationFailed::Unknown(UnknownDataPreparation {
            _preparation: Some(preparation),
            _prepared: prepared,
            reason,
        })
    }
}

/// Privately minted after actual policy and replay, not from a public identity callback.
///
/// ```compile_fail,E0599
/// use std::sync::Arc;
/// use busbar_kernel::auth::{native_admin::PreparedIdentity, native_data::DataAuthorization};
/// fn fabricate(identity: Arc<PreparedIdentity>) -> DataAuthorization {
///     DataAuthorization::from_identity(identity)
/// }
/// ```
pub struct DataAuthorization {
    preparation: DataPreparationSuccess,
    binding: Arc<RequestBinding>,
    route: Arc<NativeDataRoute>,
    selected: Option<Arc<SelectedResources>>,
    prepared: Arc<PreparedNativeIdentity>,
    lease: AdmissionLease,
    key: Arc<VirtualKey>,
    deadline: Instant,
    /// The principal's entry in its plane instance's ticket desk, held for the life of the
    /// request; `None` where no ticket store is open, and for a request that may not have a
    /// ticket minted for it ([`PendingData::complete`]).
    _issuing: Option<Serving>,
    /// The ledger the verifying calls kept their rows on: the unit this authorization registers
    /// adopts them ([`NativeDataAllocation::register`]).
    ledger: Option<Arc<busbar_ports::ledger::OpenLedger>>,
}
impl DataAuthorization {
    /// The delegate claims when the principal was admitted on a delegated `bbd_` token: the
    /// unit this authorization opens carries them, so its key is never re-read as the root's row.
    fn delegate_shared(&self) -> Option<Arc<crate::governance::delegate_token::DelegateClaims>> {
        self.prepared
            .core_key()
            .and_then(super::native_keys::CoreKey::delegate_claims)
            .cloned()
    }
    /// The record the plane stored with the ticket that admitted this request (empty when it
    /// stored none); `None` when a principal's credential did, not a ticket.
    pub fn ticket_record(&self) -> Option<&[u8]> {
        self.prepared.ticket_record()
    }

    /// Whether this request holds its own seat at its plane instance's ticket desk as a principal a
    /// ticket may be minted for ([`issuing_seat`]): the only request a credential is issued for. A
    /// request a ticket admitted holds none, whoever else of its subject is served.
    pub(crate) fn issues_as_itself(&self) -> bool {
        issuing_seat(&self.route, &self.prepared) == Some(false)
    }

    /// The resource (`<kind>:<value>`) the credential core issued that admitted this request was
    /// issued for (a holder route's issued-credential step); `None` when none did.
    pub fn issued_for(&self) -> Option<&str> {
        self.prepared.issued_for()
    }

    /// Whether this authorization was made on `route` of `driver`'s plane instance.
    pub(crate) fn made_on(
        &self,
        driver: &crate::plane_driver::port::PortDriver,
        route: u32,
    ) -> bool {
        self.route.caller.same_incarnation(driver.caller())
            && self.route.binding.line().route.rung == route
    }

    pub(crate) fn preparation(&self) -> &DataPreparationSuccess {
        &self.preparation
    }
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }

    /// The route this authorization was made on.
    pub fn route(&self) -> &Arc<NativeDataRoute> {
        &self.route
    }

    /// The governed key the verified identity earned, valid when it was judged.
    pub fn key(&self) -> &Arc<VirtualKey> {
        &self.key
    }

    /// When the standing this request was admitted on ends (Unix seconds; `None` = no expiry):
    /// the key row's `expires_at`, or the expiry of the core-signed token that admitted it,
    /// whichever is first. A live request goes on no longer than a new one would be admitted.
    pub fn standing_until(&self) -> Option<u64> {
        self.prepared.standing_until(&self.key)
    }

    /// The claims of the delegated token that admitted this request, when one did: its own id and
    /// each ancestor id are watched beside the root key ([`RequestBinding::watch_revocation`]).
    pub(crate) fn delegate(&self) -> Option<&crate::governance::delegate_token::DelegateClaims> {
        self.prepared.delegate()
    }

    /// The verified identity: what the plane is given in place of the credential.
    pub fn identity(&self) -> &busbar_ports::auth::Identity {
        self.prepared.identity()
    }

    /// The charged snapshot the identity was verified on.
    pub fn snapshot(&self) -> &Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot> {
        self.prepared.snapshot()
    }

    /// The identity is the subject every caller of an open chain shares.
    pub fn is_shared(&self) -> bool {
        self.prepared.is_anonymous()
    }

    /// Who minted the credential this request was admitted on, when core's issuer did: its
    /// reserved provider name and the client the grant was issued to. `None` otherwise.
    pub fn minted_via(&self) -> Option<(&'static str, &busbar_contract::kept::Text)> {
        self.prepared
            .issued()
            .map(|issued| (super::native_chain::ISSUED, &issued.client))
    }

    /// The delegate tail of the unit's record, when a delegated `bbd_` token admitted the request
    /// (A2 v2 section 9): read off the verified claims, never a key row. `None` otherwise.
    pub fn delegate_facts(&self) -> Option<busbar_kernel_audit::DelegateFacts> {
        self.prepared
            .core_key()
            .and_then(super::native_keys::CoreKey::delegate_facts)
    }
}

/// Who presented a request on a core route or on no route: the engine's own credentials judged by
/// the engine ([`judge_by_core`], bound to no audience: a core route is bound to none, so a
/// credential core's issuer granted for a resource is refused here), exactly as a data route
/// judges them, else the chain's instances. A key the operator minted is the same caller on
/// `/stats`, on an unknown path and on a plane's route.
async fn core_or_chain(
    app: &App,
    chain: &Arc<NativeChain>,
    cx: CallCx,
    head: super::native_keys::HeadCredentials,
    proven: Option<crate::issuer::seam::Issued>,
) -> Result<NativePreparedAnswer, DataRefused> {
    let judged = judge_by_core(app, chain, cx, &head, proven, None).await?;
    drop(head);
    let snapshot = match judged {
        CoreJudged::Admitted(prepared) => return Ok(NativePreparedAnswer::Identity(prepared)),
        CoreJudged::Chain(snapshot) => snapshot,
    };
    chain
        .prepare_snapshot(cx, snapshot)
        .await
        .map_err(|_| DataRefused::Unavailable)
}

/// The data chain's judgement of a request no route matched (design C4, question 4): the facts
/// the admission decision needs to answer 404 or 405 to a verified caller and the one 401 to
/// anyone else. Nothing is lent to any plane and nothing is claimed: an unknown path consumes no
/// replay claim and opens no unit.
pub async fn judge_unrouted(
    app: &App,
    chain: &Arc<NativeChain>,
    binding: &Arc<RequestBinding>,
    cx: CallCx,
) -> (Option<Verified>, Option<Policy>) {
    let Ok(snapshot) = binding.snapshot() else {
        return (Some(Verified::Unavailable), None);
    };
    // A proof of possession here names core's public URL: no plane's route matched.
    let (head, proven) = match judge_sender(
        app,
        snapshot,
        chain,
        None,
        app.public_url.as_deref(),
        chain.admits_keys(),
        chain.consumes("authorization"),
    )
    .await
    {
        Ok(judged) => judged,
        Err(DataRefused::Unavailable) => return (Some(Verified::Unavailable), None),
        Err(_) => return (Some(Verified::Denied), None),
    };
    let prepared = match core_or_chain(app, chain, cx, head, proven).await {
        Ok(NativePreparedAnswer::Identity(prepared)) => prepared,
        Err(DataRefused::Unavailable | DataRefused::Capacity | DataRefused::UnpaidCredentials) => {
            return (Some(Verified::Unavailable), None)
        }
        Ok(_) | Err(_) => return (Some(Verified::Denied), None),
    };
    if binding.check_live().is_err() {
        return (Some(Verified::Unavailable), None);
    }
    let verified = Verified::Identity {
        shared: prepared.is_anonymous(),
    };
    let policy = match governed_key(app, &prepared, chain, crate::store::now()) {
        Ok(_) => Policy::Valid,
        Err(DataRefused::Disabled) => Policy::Disabled,
        Err(_) => Policy::NoKey,
    };
    (Some(verified), Some(policy))
}

/// Separate from the money phase: a successful grant cannot open effects while the
/// actual callback identity and physical execution transition are still unchecked.
pub(crate) struct NativeDataEffectGate {
    binding: Arc<RequestBinding>,
    ready: AtomicBool,
    deadline: Instant,
    /// The request selected no resource. One that did runs under its descriptor's authority
    /// alone: no hook is run for it, before its money or after.
    hooks: bool,
    /// A verified request that opens no unit: where its hooks' records are kept. `None` for a
    /// request that opens one (its refusal custody or its journal keeps them).
    records: Option<Arc<crate::plane_driver::port_hooks::HookRecords>>,
}
impl NativeDataEffectGate {
    fn new(binding: Arc<RequestBinding>, deadline: Instant, hooks: bool) -> Self {
        Self {
            binding,
            deadline,
            ready: AtomicBool::new(false),
            hooks,
            records: None,
        }
    }
    /// The gate of a verified request that opens no unit ([`UnbilledInvocation`]). It is never
    /// made ready, so no effect is ever allowed under it; its hooks are heard while the
    /// physical request is live and inside `deadline`, and their records are kept in `records`.
    fn unbilled(
        binding: Arc<RequestBinding>,
        deadline: Instant,
        records: Arc<crate::plane_driver::port_hooks::HookRecords>,
    ) -> Self {
        Self {
            binding,
            deadline,
            ready: AtomicBool::new(false),
            hooks: true,
            records: Some(records),
        }
    }
    pub(crate) fn records(&self) -> Option<Arc<crate::plane_driver::port_hooks::HookRecords>> {
        self.records.clone()
    }
    /// The physical request's one process admission.
    pub(crate) fn request(&self) -> &crate::limits::process_admission::RequestLease {
        self.binding.request()
    }
    pub(crate) fn effects_allowed(&self) -> bool {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "one monotonic clock read per effect gate check against the request deadline fixed at admission; no allocation, and an earlier op reading could let an effect start past its deadline"
            )
        )]
        let allowed = self.ready.load(Ordering::Acquire)
            // MEDIA-OWNED: a call whose life is its media session's is not bounded by its request's
            // deadline ([`RequestBinding::media_owns`]); a cancel still ends its effects.
            && (self.binding.media_owned() || Instant::now() < self.deadline)
            && self.binding.check_executing().is_ok();
        allowed
    }
    /// Whether core may call the route's hooks for this request
    /// ([`InvocationContext::hooks_allowed`], which has already judged the request's phase).
    /// `before_money`: the walk is resolved and the money not yet asked, so the physical
    /// execution transition has not happened: the request must still be live and inside its
    /// deadline. After money, a hook is heard exactly while effects are.
    pub(crate) fn hooks_allowed(&self, before_money: bool) -> bool {
        self.hooks
            && if before_money {
                self.binding
                    .check_live_now()
                    .is_ok_and(|live_at| live_at < self.deadline)
            } else {
                self.effects_allowed()
            }
    }
}

struct Registration {
    context: InvocationContext,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.context.retire();
    }
}

/// One verified request on a route that opens no unit, registered so the route's hooks have a
/// request to run under ([`NativeDataRoute::hook_invocation`]). Dropping it ends the
/// registration: no hook is heard under it afterwards. It holds no money and opens nothing.
pub struct UnbilledInvocation {
    registration: Registration,
    records: Arc<crate::plane_driver::port_hooks::HookRecords>,
}
impl UnbilledInvocation {
    /// The session's invocation (`ServeIn::invocation`).
    pub fn context(&self) -> &InvocationContext {
        &self.registration.context
    }
    /// The records of the hooks that ran for this request, in the order they ran: what its
    /// audit record names its hooks from. No unit holds them.
    pub fn hooks(&self) -> Vec<busbar_kernel_audit::record::HookApplied> {
        self.records.rows()
    }
    /// The hook that refused the request, by its configured name; `None` when no hook did.
    pub fn refused_by(&self) -> Option<busbar_contract::kept::Text> {
        self.records.refused_by()
    }
}

/// Owns the newly inserted record and exact original request, never an arbitrary existing context.
pub struct NativeDataAllocation {
    authorization: DataAuthorization,
    physical: PhysicalExecutionOwner,
    registration: Arc<Registration>,
    gate: Arc<NativeDataEffectGate>,
    allocation: RequestAllocation,
    audit: Arc<crate::teller::native_data_audit::NativeAuditState>,
}
impl NativeDataAllocation {
    pub fn register(physical: AuthorizedPhysicalData) -> Result<Self, DataRefused> {
        let (authorization, physical) = physical.into_parts();
        // One reading for both deadlines: the binding's own and the authorization's.
        let live_at = authorization
            .binding
            .check_live_now()
            .map_err(|_| DataRefused::Cancelled)?;
        if live_at >= authorization.deadline {
            return Err(DataRefused::Cancelled);
        }
        let plan = &authorization.route;
        let unit = plan.owners.keys.mint();
        let gate = Arc::new(NativeDataEffectGate::new(
            authorization.binding.clone(),
            authorization.deadline,
            authorization.selected.is_none(),
        ));
        let units = plan.owners.generation.core().units();
        let record = units
            .pre_admitted_data(
                unit.get(),
                &plan.caller,
                crate::host_units::UnitRecord {
                    principal: Some(authorization.key.clone()),
                    depth: 0,
                    delegate: authorization.delegate_shared(),
                },
                gate.clone(),
            )
            .ok_or(DataRefused::Unit)?;
        // The rows the chain stated while it verified the credential belong to this request: its unit
        // adopts them, so they post on its principal's account.
        if let Some(ledger) = &authorization.ledger {
            busbar_ports::ledger::adopt(ledger, unit.get());
        }
        let context = match InvocationContext::new(
            plan.owners.generation.clone(),
            plan.caller.clone(),
            unit.get(),
        ) {
            Ok(context) => context,
            Err(_) => {
                units.ended_if_record(unit.get(), &record);
                return Err(DataRefused::Unit);
            }
        };
        let registration = Arc::new(Registration { context });
        let allocation = RequestAllocation::new(
            registration.context.clone(),
            plan.cost.clone(),
            authorization.prepared.snapshot().now_s(),
        )
        .map_err(|_| DataRefused::Unit)?;
        let allocation = match &authorization.selected {
            Some(selected) => allocation.with_selection(Arc::clone(selected)),
            None => allocation,
        };
        // The route's record says whether its unit moves money (DESIGN-REFINE
        // MONEY-DECLARED-UNITS): one that charges no money unit is a counted unit, admitted with
        // no price and no budget judged.
        let allocation = if plan.record.charges_money() {
            allocation
        } else {
            allocation.counted()
        }
        // Its admission fee is the sum of the fees of the fee units the route charges.
        .charging(plan.record.fee_units());
        let audit = crate::teller::native_data_audit::NativeAuditState::new(
            registration.context.clone(),
            authorization.key.clone(),
            authorization.binding.clone(),
        )
        .map_err(|_| DataRefused::Capacity)?;
        Ok(Self {
            audit,
            authorization,
            physical,
            registration,
            gate,
            allocation,
        })
    }

    pub fn request(&self) -> &crate::limits::process_admission::RequestLease {
        self.authorization.binding.request()
    }

    /// Who minted the credential this request was admitted on, when core's issuer did (the
    /// core-issuer design S14): the issuing provider's reserved name and the client the grant was
    /// issued to, as the issuer asserts it. `None` for every other credential. What the unit's record seals.
    pub fn minted_via(&self) -> Option<(&'static str, &busbar_contract::kept::Text)> {
        self.authorization.minted_via()
    }

    /// The delegate tail of the unit's record, when a delegated `bbd_` token admitted the request
    /// (A2 v2 section 9). `None` for every other credential.
    pub fn delegate_facts(&self) -> Option<busbar_kernel_audit::DelegateFacts> {
        self.authorization.delegate_facts()
    }

    /// Honour `on_exhaust: downgrade` on this unit's walk, judged by the governance book that
    /// will admit it (`RequestAllocation::with_downgrades`).
    pub fn with_downgrades(mut self, governance: Arc<crate::governance::GovState>) -> Self {
        self.allocation = self.allocation.with_downgrades(governance);
        self
    }

    /// Top up this node's fleet credit before admission (`RequestAllocation::prepare_fleet_caps`).
    pub async fn prepare_fleet_caps(&mut self) {
        self.allocation.prepare_fleet_caps().await;
    }

    /// Transfer the original allocation's one-shot audit registration to Node custody.
    pub fn take_audit_registration(
        &mut self,
    ) -> Result<crate::teller::native_data_audit::NativeAuditRegistration, DataRefused> {
        self.audit
            .take_registration()
            .map_err(|_| DataRefused::Unit)
    }

    pub fn context(&self) -> &InvocationContext {
        &self.registration.context
    }

    /// Wrap the existing same-Task monetary callback. The opaque DATA carrier, not a
    /// free Pending or InvocationContext, unlocks the resource-scoped preparatory phase.
    pub fn into_pending(
        self,
        commit: impl FnOnce(RequestMemberSetReceipt) -> Result<AdmittedUnit, ClientRefusal>
            + Send
            + 'static,
    ) -> NativeDataPending {
        self.into_pending_using(
            move |receipt, ()| commit(receipt),
            |allocation, routes, commit| {
                Pending::new(allocation, routes, None, move |receipt| commit(receipt, ()))
            },
            |pending| pending,
        )
    }

    /// Wire the original candidate's route and budgets before exposing the preparatory Task.
    pub fn into_pending_runtime(
        self,
        seat: &PortSeat,
        journal: Option<Arc<dyn crate::plane_driver::HookJournal>>,
        commit: impl FnOnce(RequestMemberSetReceipt) -> Result<AdmittedUnit, ClientRefusal>
            + Send
            + 'static,
    ) -> Result<NativeDataPending, DataRefused> {
        if !seat
            .driver
            .caller()
            .same_incarnation(&self.authorization.route.caller)
            || !Arc::ptr_eq(
                &seat.request_routes,
                &self.authorization.route.owners.routes,
            )
        {
            return Err(DataRefused::Binding);
        }
        let route = seat
            .retain_route(
                self.context(),
                self.authorization.route.binding.line().route.rung,
            )
            .ok_or(DataRefused::Binding)?;
        let budget = seat.channel_budget.unit();
        Ok(self.into_pending_using(
            move |receipt, ()| commit(receipt),
            move |allocation, routes, commit| {
                Pending::new(allocation, routes, journal, move |receipt| {
                    commit(receipt, ())
                })
            },
            move |pending| pending.with_route(route).with_channel_budget(budget),
        ))
    }

    fn into_pending_using<D: Send + 'static>(
        self,
        commit: impl FnOnce(RequestMemberSetReceipt, D) -> Result<AdmittedUnit, ClientRefusal>
            + Send
            + 'static,
        build: impl FnOnce(RequestAllocation, Arc<RequestRoutes>, DataCommit<D>) -> Pending,
        configure: impl FnOnce(Pending) -> Pending,
    ) -> NativeDataPending {
        let Self {
            authorization,
            physical,
            registration,
            gate,
            allocation,
            audit,
        } = self;
        let execution = Arc::new(OnceLock::new());
        let retained = execution.clone();
        let context = registration.context.clone();
        let routes = authorization.route.owners.routes.clone();
        let route = authorization.route.clone();
        let selected = authorization.selected.clone();
        let prepared = authorization.prepared.clone();
        let binding = authorization.binding.clone();
        let deadline = authorization.deadline;
        let key = authorization.key.clone();
        let custody = Arc::new(Mutex::new(DataCommitCustody {
            phase: DataCommitPhase::Awaiting,
            bundle: Some(DataCommitBundle {
                authorization,
                physical,
                registration,
            }),
            refusal: None,
        }));
        let commit_custody = custody.clone();
        let commit_audit = audit.clone();
        let pending = build(
            allocation,
            routes,
            Box::new(move |receipt, declaration| {
                let refuse = || ClientRefusal {
                    status: 503,
                    code: busbar_plugin_sdk::fail::refused::R_POLICY,
                    text: "native data admission refused".into(),
                };
                {
                    let mut custody = commit_custody.lock().map_err(|_| refuse())?;
                    let bundle = custody.bundle.as_ref().ok_or_else(refuse)?;
                    // The binding's liveness is asked last and answers the reading it judged at;
                    // the authorization's deadline is judged at that same reading. It is taken
                    // after every lock these checks take: no deadline is judged before a lock.
                    if custody.phase != DataCommitPhase::Awaiting
                        || !commit_audit.node_ready()
                        || !bundle.registration.context.is_live()
                        || !bundle
                            .authorization
                            .binding
                            .check_live_now()
                            .is_ok_and(|live_at| live_at < bundle.authorization.deadline)
                    {
                        return Err(refuse());
                    }
                    custody.phase = DataCommitPhase::Committing;
                }
                // The original physical owner remains installed while the callback runs.
                // No custody lock crosses monetary work or a plugin/Store call.
                let admitted = match commit(receipt, declaration) {
                    Ok(admitted) => admitted,
                    Err(decision) => {
                        let mut custody = commit_custody.lock().map_err(|_| refuse())?;
                        custody.phase = DataCommitPhase::ExpectedPreMoneyRefusal;
                        custody.refusal = Some(decision.clone());
                        return Err(decision);
                    }
                };
                let bundle = {
                    let mut custody = commit_custody.lock().map_err(|_| refuse())?;
                    custody.phase = DataCommitPhase::MoneyAccepted;
                    let bundle = custody.bundle.as_ref().ok_or_else(refuse)?;
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "one monotonic clock read at the money-accepted commit, against the authorization deadline fixed at admission; no allocation, and an earlier op reading could commit past the deadline"
                        )
                    )]
                    if !admitted
                        .request
                        .context()
                        .same_unit(&bundle.registration.context)
                        || !bundle.registration.context.is_live()
                        || Instant::now() >= bundle.authorization.deadline
                        || admitted.unit.ctx.key != admitted.request.unit()
                        || !Arc::ptr_eq(admitted.request.key(), &bundle.authorization.key)
                    {
                        return Err(refuse());
                    }
                    commit_audit.bind_money(&admitted).map_err(|_| refuse())?;
                    let bundle = custody.bundle.take().ok_or_else(refuse)?;
                    custody.phase = DataCommitPhase::ExecutingTransferred;
                    bundle
                };
                let proof = DataExecutionAdmission {
                    authorization: bundle.authorization,
                    physical: bundle.physical,
                    registration: bundle.registration,
                    money: admitted.request.clone(),
                };
                if proof.physical.start_execution(&proof).is_err() {
                    return Err(refuse());
                }
                // The scope the plane admitted the request on, now resolved, joins the watch
                // made at its admission: a narrowing of the key that takes it away cuts.
                if let Some(scope) = crate::plane_driver::request_admission::AdmittedScope::of(
                    &proof.authorization.route.owners.routes,
                    &proof.money,
                ) {
                    proof.binding().hold_admitted_scope(scope);
                }
                commit_audit.executing().map_err(|_| refuse())?;
                retained.set(proof).map_err(|_| refuse())?;
                gate.ready.store(true, Ordering::Release);
                Ok(admitted)
            }),
        );
        NativeDataPending {
            audit,
            custody,
            key,
            pending: Arc::new(configure(pending)),
            execution,
            context,
            route,
            selected,
            prepared,
            binding,
            deadline,
        }
    }
}

struct DataCommitBundle {
    authorization: DataAuthorization,
    physical: PhysicalExecutionOwner,
    registration: Arc<Registration>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DataCommitPhase {
    Awaiting,
    Committing,
    MoneyAccepted,
    ExecutingTransferred,
    ExpectedPreMoneyRefusal,
    RefusalTransferred,
}

struct DataCommitCustody {
    phase: DataCommitPhase,
    bundle: Option<DataCommitBundle>,
    refusal: Option<ClientRefusal>,
}

pub(crate) struct DataRefusalCustody {
    authorization: DataAuthorization,
    _registration: Arc<Registration>,
}
impl DataRefusalCustody {
    pub(crate) fn matches(&self, binding: &Arc<RequestBinding>) -> bool {
        Arc::ptr_eq(&self.authorization.binding, binding)
    }
}

type DataCommit<D> =
    Box<dyn FnOnce(RequestMemberSetReceipt, D) -> Result<AdmittedUnit, ClientRefusal> + Send>;

pub struct NativeDataPending {
    audit: Arc<crate::teller::native_data_audit::NativeAuditState>,
    binding: Arc<RequestBinding>,
    deadline: Instant,
    route: Arc<NativeDataRoute>,
    selected: Option<Arc<SelectedResources>>,
    prepared: Arc<PreparedNativeIdentity>,
    pending: Arc<Pending>,
    execution: Arc<OnceLock<DataExecutionAdmission>>,
    context: InvocationContext,
    custody: Arc<Mutex<DataCommitCustody>>,
    /// The governed key admission admitted the principal as ([`governed_key`]): what ENTITLE judges it by.
    key: Arc<VirtualKey>,
}
impl NativeDataPending {
    pub(crate) fn take_refusal(
        &self,
        decision: &ClientRefusal,
    ) -> Result<(PhysicalExecutionOwner, DataRefusalCustody), DataRefused> {
        let mut custody = self.custody.lock().map_err(|_| DataRefused::Unit)?;
        // Either money itself refused this decision, or the session refused before money was
        // ever asked (the key's grant, the plane's own refusal of its input): the commit never
        // ran, and once the bundle leaves here it never can.
        let before_money = match custody.phase {
            DataCommitPhase::ExpectedPreMoneyRefusal => custody.refusal.as_ref() == Some(decision),
            DataCommitPhase::Awaiting => custody.refusal.is_none(),
            _ => false,
        };
        if !before_money || self.execution.get().is_some() || self.pending.admitted().is_some() {
            return Err(DataRefused::Unit);
        }
        let bundle = custody.bundle.take().ok_or(DataRefused::Unit)?;
        custody.phase = DataCommitPhase::RefusalTransferred;
        drop(custody);
        // The records of the hooks that ran before the refusal, the refusing hook's among them.
        // The stage held them for a unit that never opened; the refusal takes them, once, and
        // the request's own audit record is written from them: handed to the node's journal
        // under the number the request is registered and recorded under (no unit is opened for
        // it and none is needed).
        let hooks = self.audit.take_hook_records();
        if !hooks.is_empty() {
            if let Some(journal) = self.pending.journal() {
                journal.hooks_ran(&crate::plane_driver::HooksRan {
                    unit: busbar_contract::UnitKey::new(self.context.unit()),
                    hooks: &hooks,
                });
            }
        }
        Ok((
            bundle.physical,
            DataRefusalCustody {
                authorization: bundle.authorization,
                _registration: bundle.registration,
            },
        ))
    }

    /// Where the hook stage of this request puts its records when the request is refused
    /// before its unit opens: the request's own audit custody. [`Self::take_refusal`] takes
    /// them from it.
    pub(crate) fn refusal_records(&self) -> Arc<crate::plane_driver::port_hooks::HookRecords> {
        self.audit.hook_records()
    }

    pub fn is_live(&self) -> bool {
        // The binding's liveness answers the reading it judged at (after its lock); the pending
        // deadline is judged at that same reading.
        // MEDIA-OWNED: a call whose life is its media session's is past its request: neither the
        // binding's deadline (`check_live_now`) nor the pending one bounds it; a cancel still does.
        self.context.is_live()
            && self
                .binding
                .check_live_now()
                .is_ok_and(|live_at| self.binding.media_owned() || live_at < self.deadline)
    }

    /// MEDIA-OWNED: this request's call answered its caller first and holds an accepted media
    /// session: its life is that media session's from here ([`RequestBinding::media_owns`]).
    pub fn media_owns(&self) {
        self.binding.media_owns();
    }

    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.binding
    }
    /// The carriers the route's chain judged: withheld from the plane.
    pub fn withheld(&self) -> &Arc<[Box<str>]> {
        self.route.withheld()
    }
    /// The resources the plane selected after verification; `None` on a route that selects none.
    pub fn selected(&self) -> Option<&SelectedResources> {
        self.selected.as_deref()
    }
    /// The plane route (rung) this request was admitted on.
    pub fn route(&self) -> u32 {
        self.route.binding.line().route.rung
    }
    /// Whether the route this request was admitted on keeps state per caller: its record states
    /// CALLERS_DISTINCT ([`super::route_record::CallerState::Distinct`]). Only there does the
    /// plane own records of its caller's own beyond keyed writes: a run's durable work and usage
    /// custody (`port_session`'s DATA answer check). A shared route's plane owns none.
    pub(crate) fn owns_records(&self) -> bool {
        self.route.record.caller_state == super::route_record::CallerState::Distinct
    }
    pub fn identity(&self) -> &busbar_ports::auth::Identity {
        self.prepared.identity()
    }
    /// The class the request is handed to its plane as (`PlaneReq.auth`): `CALLER_HOLDER`, whether a
    /// principal's credential or a core-issued one admitted it (the latter known by
    /// [`Self::ticket_record`]).
    pub(crate) fn auth_class(&self) -> u32 {
        auth_class(self.prepared.ticket_record().is_some())
    }
    /// `PlaneReq.ticket_record`: the record the plane stored with the ticket that admitted this
    /// request; empty when it stored none or no ticket did.
    pub(crate) fn ticket_record(&self) -> &[u8] {
        self.prepared.ticket_record().unwrap_or_default()
    }
    /// The resource (`<kind>:<value>`) the credential core issued that admitted this request was
    /// issued for (a holder route's issued-credential step); `None` when none did. The session
    /// binds the walk to its member (`plane_driver::port_serve::issued_walk`).
    pub(crate) fn issued_for(&self) -> Option<&str> {
        self.prepared.issued_for()
    }
    pub fn snapshot(&self) -> &Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot> {
        self.prepared.snapshot()
    }
    pub(crate) fn accepts(
        &self,
        driver: &crate::plane_driver::port::PortDriver,
        route: u32,
    ) -> bool {
        self.audit.node_ready()
            && self.is_live()
            && self.route.caller.same_incarnation(driver.caller())
            && Arc::ptr_eq(self.route.owners.generation.core(), driver.core())
            && self.route.binding.line().route.rung == route
            && self
                .selected
                .as_ref()
                .is_none_or(|selected| selected.request().route() == route)
    }

    /// The governed key this request was admitted as (`governed_key`: a registry key, a ticket's issuer key, or
    /// the key a role binding grants the verified identity), held from admission for ENTITLE.
    pub fn admitted_key(&self) -> &Arc<VirtualKey> {
        &self.key
    }
    /// Whether the principal was admitted on a delegated `bbd_` token: its admitted key is an
    /// effective key whose id names the root, so no recoverable work is opened for it (a recovery
    /// binding re-reads the root's row by that id).
    pub fn delegated(&self) -> bool {
        self.prepared
            .core_key()
            .is_some_and(super::native_keys::CoreKey::delegated)
    }
    /// Whether this unit holds its own seat at its plane instance's ticket desk as a principal a
    /// ticket may be minted for ([`issuing_seat`], held by its authorization in custody): the only
    /// DATA unit a credential is issued from (`port_session::Once::data_issue`).
    pub(crate) fn issues_as_itself(&self) -> bool {
        issuing_seat(&self.route, &self.prepared) == Some(false)
    }
    /// Only the original physical request's verified bearer can delegate. Ticket, anonymous,
    /// issuer and plugin identities carry no such proof. Nested and hook units own no physical admission.
    pub(crate) fn credential_key(&self) -> Option<&super::native_keys::CoreKey> {
        if self.admitted().is_none()
            || !self.context.effects_allowed()
            || !self.binding.connection().permits_credential()
        {
            return None;
        }
        self.prepared.credential_key()
    }

    pub(crate) fn pending(&self) -> &Arc<Pending> {
        &self.pending
    }
    pub fn context(&self) -> &InvocationContext {
        &self.context
    }
    /// Whether this runtime belongs to the exact original invocation of `owner`.
    pub fn owned_by(&self, owner: &crate::teller::native_data_audit::NativeAuditOwner) -> bool {
        self.context.same_unit(owner.invocation())
    }
    pub fn execution(&self) -> Option<&DataExecutionAdmission> {
        self.execution.get()
    }

    /// Lend the same accepted monetary owner for the registered response's terminal join.
    pub fn admitted(&self) -> Option<&AdmittedUnit> {
        self.execution.get()?;
        self.pending.admitted()
    }
}

/// Actual DATA + physical + exact-context + monetary completion. No public constructor.
pub struct DataExecutionAdmission {
    authorization: DataAuthorization,
    physical: PhysicalExecutionOwner,
    registration: Arc<Registration>,
    money: AdmittedRequest,
}
impl DataExecutionAdmission {
    pub fn binding(&self) -> &Arc<RequestBinding> {
        &self.authorization.binding
    }
    pub fn selected(&self) -> Option<&SelectedResources> {
        self.authorization.selected.as_deref()
    }
    pub fn context(&self) -> &InvocationContext {
        &self.registration.context
    }
    pub fn identity(&self) -> &busbar_ports::auth::Identity {
        self.authorization.prepared.identity()
    }
    pub fn principal(&self) -> &Arc<VirtualKey> {
        &self.authorization.key
    }
    pub fn lease(&self) -> &AdmissionLease {
        &self.authorization.lease
    }
    pub fn money(&self) -> &AdmittedRequest {
        &self.money
    }
}

/// Verify the caller of a core route that requires a key (`/stats`, a plugin's own keyed route)
/// with the data chain: the credential on the head, the key the identity earns valid now, the
/// replay claim. The same three steps a plane's principal route runs; no plane, no selection, no
/// unit.
pub async fn verify_core_key(
    chain: &Arc<NativeChain>,
    binding: &Arc<RequestBinding>,
    cx: CallCx,
) -> Result<crate::inbound::native::CoreKeyAuthorization, DataRefused> {
    verify_core_key_for(chain, binding, cx, &[]).await
}

/// [`verify_core_key`] for a core route that also admits a key bound to one of `audiences` (and no other): the
/// route is a visit to an address a plane seat minted, so its caller holds that seat's audience. A key bound to
/// none is judged first, exactly as on every core route; only a credential that one refuses is judged for each
/// audience in turn. An audience not named stays the one 401.
pub async fn verify_core_key_for(
    chain: &Arc<NativeChain>,
    binding: &Arc<RequestBinding>,
    cx: CallCx,
    audiences: &[Box<str>],
) -> Result<crate::inbound::native::CoreKeyAuthorization, DataRefused> {
    let live_at = binding
        .check_live_now()
        .map_err(|_| DataRefused::Cancelled)?;
    if !chain.is_data()
        || cx.request_id != binding.invocation().request_id().get()
        || binding.deadline().is_some_and(|at| cx.deadline > at)
        || live_at >= cx.deadline
    {
        return Err(DataRefused::Binding);
    }
    let snapshot = binding.snapshot().map_err(|_| DataRefused::Capacity)?;
    // A core route's proof of possession names core's public URL.
    let app = binding.app();
    let (head, proven) = judge_sender(
        app,
        snapshot,
        chain,
        None,
        app.public_url.as_deref(),
        chain.admits_keys(),
        chain.consumes("authorization"),
    )
    .await?;
    let judged = if audiences.is_empty() {
        judge_by_core(app, chain, cx, &head, proven, None).await
    } else {
        let mut judged = judge_by_core(app, chain, cx, &head, proven.clone(), None).await;
        for audience in audiences {
            if !matches!(judged, Err(DataRefused::Credential)) {
                break;
            }
            judged = judge_by_core(app, chain, cx, &head, proven.clone(), Some(&**audience)).await;
        }
        judged
    };
    drop(head);
    let prepared = match judged? {
        CoreJudged::Admitted(prepared) => prepared,
        CoreJudged::Chain(snapshot) => match chain
            .prepare_snapshot(cx, snapshot)
            .await
            .map_err(|_| DataRefused::Unavailable)?
        {
            NativePreparedAnswer::Identity(prepared) => prepared,
            _ => return Err(DataRefused::Credential),
        },
    };
    binding.check_live().map_err(|_| DataRefused::Cancelled)?;
    let mut key = None;
    let lease = binding
        .handle()
        .admit_current(binding.app(), binding.invocation(), |app| {
            // A pass may be discarded and run again: each starts from a clean capture.
            key = None;
            let now = crate::store::now();
            prepared.fresh(now).map_err(|_| DataRefused::Policy)?;
            if !prepared.belongs_to(chain)
                || app.config_generation.load(Ordering::Acquire) != chain.epoch()
            {
                return Err(DataRefused::Binding);
            }
            key = Some(governed_key(app, &prepared, chain, now)?);
            Ok(())
        })
        .map_err(|refusal| match refusal {
            // Refused stale, the closure's last pass discarded: the stale answer.
            crate::state::AdmissionRefusal::StaleGeneration => DataRefused::Policy,
            crate::state::AdmissionRefusal::Policy(reason) => reason,
        })?;
    match prepared.claim_classified().await {
        super::native_admin::NativeReplayClaim::Claimed => {}
        super::native_admin::NativeReplayClaim::Duplicate => return Err(DataRefused::Replay),
        super::native_admin::NativeReplayClaim::Unknown(_) => return Err(DataRefused::Unavailable),
        super::native_admin::NativeReplayClaim::Inconsistent => return Err(DataRefused::Binding),
    }
    binding.check_live().map_err(|_| DataRefused::Cancelled)?;
    let key = key.ok_or(DataRefused::Policy)?;
    let until = prepared.standing_until(&key);
    Ok(crate::inbound::native::CoreKeyAuthorization::new(
        Arc::clone(binding),
        key,
        until,
        prepared,
        lease,
    ))
}

/// The data chain's judgement of a head no route carries (BA-F-9, the head-only judgement): a
/// line session's credential and the token exchange's are judged here, by the same steps a
/// plane's principal route runs before its key policy ([`NativeDataRoute::prepare`]): the sender
/// constraint (a proof-of-possession presentation is proven only at `proof_url`, the URL the head was received
/// at; with none, as on a line session, every sender-constrained presentation is refused), the
/// audience the head is bound to, core's own judgement of its own credentials ([`judge_by_core`]:
/// a core-signed token, a credential core's issuer issued), then the chain's instances and their
/// verdict facts. Nothing
/// is lent to any plane and nothing is claimed: the caller decides what the identity earns and
/// wins its replay claim ([`PreparedNativeIdentity::claim_classified`]) as the last step of its
/// own admission.
pub async fn judge_head(
    app: &App,
    chain: &Arc<NativeChain>,
    snapshot: Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>,
    audience: Option<&str>,
    proof_url: Option<&str>,
    cx: CallCx,
) -> Result<Arc<PreparedNativeIdentity>, DataRefused> {
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "one monotonic clock read per data-chain judgement, against the request deadline fixed at admission; no allocation"
        )
    )]
    if !chain.is_data()
        || app.config_generation.load(Ordering::Acquire) != chain.epoch()
        || Instant::now() >= cx.deadline
    {
        return Err(DataRefused::Binding);
    }
    let (head, proven) = judge_sender(
        app,
        snapshot,
        chain,
        None,
        proof_url,
        chain.admits_keys(),
        chain.consumes("authorization"),
    )
    .await?;
    if let Some(audience) = audience {
        refuse_foreign_audience(&head, chain, chain.consumes("authorization"), audience)?;
    }
    let now_s = head.snapshot().now_s();
    let judged = judge_by_core(app, chain, cx, &head, proven, audience).await?;
    drop(head);
    let snapshot = match judged {
        CoreJudged::Admitted(prepared) => return Ok(prepared),
        CoreJudged::Chain(snapshot) => snapshot,
    };
    let NativePreparedAnswer::Identity(prepared) = chain
        .prepare_snapshot(cx, snapshot)
        .await
        .map_err(|_| DataRefused::Unavailable)?
    else {
        return Err(DataRefused::Credential);
    };
    let identity = prepared.identity();
    let facts = super::verdict_facts::VerdictFacts {
        audience: identity.audience(),
        bound: identity.bound(),
        live_until_s: identity.live_until_s(),
    };
    let judged_audience = audience.filter(|_| facts.audience.is_some());
    super::verdict_facts::judge(&facts, judged_audience, now_s)
        .map_err(|_| DataRefused::Credential)?;
    Ok(prepared)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/native_data_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/native_data_hooks_tests.rs"]
mod hooks_tests;
