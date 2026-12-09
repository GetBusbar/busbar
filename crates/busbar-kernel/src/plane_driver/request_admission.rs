// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One checked native allocation, retained walk and monetary admission.
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use busbar_contract::kept::Text;
use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;

use super::money::UnitMoney;
use super::port_egress::SeatMemberSet;
use super::provider_catalog::{CatalogPlan, RouteKind};
use crate::cost::CostBasis;
use crate::governance::{AdmitGrant, GovState, PLANE_LANE_SEP};
use crate::host_services::InvocationContext;
use crate::plane_grants::grant::approves;
use crate::resource_admission::SelectedResources;

#[path = "request_registration.rs"]
mod registration;
use registration::SelectedCommand;
#[path = "request_member_sets.rs"]
mod sections;
pub use crate::off_path::plane_request_admission::{
    declared_groups, declared_groups_in, group_entries, member_entries,
};
pub use sections::{DeclaredGroup, SectionMemberSet};
#[path = "request_current.rs"]
mod current;
pub(crate) use current::AdmittedScope;

const REGISTERED: u8 = 0;
const RESOLVING: u8 = 1;
const READY: u8 = 2;
const COMMITTING: u8 = 3;
const ADMITTED: u8 = 4;
const ENDED: u8 = 5;
/// A verified request on a route that opens no unit: its route's hooks are heard, as a billed
/// request's are between its walk and its money, and it never leaves this phase but to end. No
/// transition starts here, so no money can be asked and no effect allowed under it.
const UNBILLED: u8 = 6;

/// Shared only by the actual registered record and its checked invocation clones.
pub(crate) struct AdmissionPhase {
    phase: AtomicU8,
    /// The rates and the arrival (epoch seconds) the request is admitted under, fixed as it is allocated.
    terms: std::sync::OnceLock<(Arc<CostBasis>, u64)>,
}
impl AdmissionPhase {
    fn starting(phase: u8) -> Self {
        Self {
            phase: AtomicU8::new(phase),
            terms: std::sync::OnceLock::new(),
        }
    }
    pub(crate) fn pending() -> Self {
        Self::starting(REGISTERED)
    }
    pub(crate) fn admitted() -> Self {
        Self::starting(ADMITTED)
    }
    /// A verified request that opens no unit (`UNBILLED`).
    pub(crate) fn unbilled() -> Self {
        Self::starting(UNBILLED)
    }
    /// The request opens no unit and never will.
    pub(crate) fn opens_no_unit(&self) -> bool {
        self.at(UNBILLED)
    }
    pub(crate) fn effects_allowed(&self) -> bool {
        self.at(ADMITTED)
    }
    /// The request's walk is resolved (the key's grant of it is judged) and its money has not
    /// been asked: where a hook that may refuse is heard. A request that opens no unit stands
    /// there for its whole life: it is verified, and there is no money to ask.
    pub(crate) fn before_money(&self) -> bool {
        let phase = self.phase.load(Ordering::Acquire);
        phase == READY || phase == UNBILLED
    }
    /// The terms of a request whose walk is resolved and whose money will be asked and has not been: what a unit its
    /// hook opens now is admitted under. `None` in every other phase.
    pub(crate) fn unasked_terms(&self) -> Option<&(Arc<CostBasis>, u64)> {
        self.at(READY).then(|| self.terms.get()).flatten()
    }
    pub(crate) fn end(&self) {
        self.phase.store(ENDED, Ordering::Release);
    }
    fn change(&self, from: u8, to: u8) -> Result<(), AdmissionError> {
        self.phase
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| AdmissionError::Phase)
    }
    fn at(&self, phase: u8) -> bool {
        self.phase.load(Ordering::Acquire) == phase
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionError {
    Phase,
    Stale,
    Principal,
    Route,
    Scope,
    Money,
    /// A name no route holds, asked for under a rate card that prices nothing by that name, by a
    /// key whose grant reaches it: v1.5.5's `no_rate` (`governance_guard`, the all-or-nothing
    /// pricing arm). Refused before any money, never served unpriced and never dialled.
    NoRate,
}

/// Operator domain is distinct from the internal walk key and the pricing lane. Core knows one
/// kind of routed domain (ONE-PATH, Route): the name the plane forwarded, whichever walk holds it
/// (a member group, the seat's whole registration walk, one member on its own) or the registered
/// command it names. What the name means to the plane (a member set, a member, a server) core never learns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestDomain {
    Named(String),
    Local,
}
impl RequestDomain {
    /// The operator name the unit's member set is qualified with (`""` for a local unit).
    pub fn name(&self) -> &str {
        match self {
            Self::Named(n) => n,
            Self::Local => "",
        }
    }
}

/// The members a unit may reach, walk by walk, by their qualified names
/// (`<instance><sep><member>`). A walk the key reaches whole shares the routes' own member list,
/// made once with the generation; a narrowed walk holds its own shorter list. Either way a name
/// is shared text: a grant spells no name and copies none.
pub type MemberGrants = BTreeMap<Text, Arc<[Text]>>;

/// One walk's key and its members' qualified names, in configured order.
pub(crate) type WalkLanes = (Text, Arc<[Text]>);

/// `lanes` less the ones `keep` drops, in order. When none is dropped it is the routes' own
/// list, shared: an unnarrowed grant builds nothing.
fn granted(lanes: &Arc<[Text]>, keep: impl Fn(usize, &Text) -> bool) -> Arc<[Text]> {
    if lanes.iter().enumerate().all(|(at, lane)| keep(at, lane)) {
        return Arc::clone(lanes);
    }
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "only for a walk the key's grant narrows, bounded by the walk's configured members"
        )
    )]
    lanes
        .iter()
        .enumerate()
        .filter(|(at, lane)| keep(*at, lane))
        .map(|(_, lane)| lane.clone())
        .collect()
}

/// CALLER-KEY rule 3: the grant kind of each of `catalog`'s walks, in `member_sets()` order: the caller-credential
/// kind for a walk holding a Caller-source member (one whose carrier assembly fixed), else `seat`. Made once, when
/// the seat's routes are built.
fn caller_grant_kinds(catalog: &CatalogPlan, seat: Option<&Arc<str>>) -> Vec<Option<Arc<str>>> {
    let caller: Arc<str> = Arc::from(crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND);
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "construction: once when the seat's routes are built, bounded by the catalog's configured walks"
        )
    )]
    catalog
        .member_sets()
        .keys()
        .map(|walk| {
            let callers = catalog.targets().iter().any(|((at, _), target)| {
                at == walk && crate::auth_bindings::caller_source::is_caller_member(target)
            });
            if callers {
                Some(Arc::clone(&caller))
            } else {
                seat.cloned()
            }
        })
        .collect()
}

/// The operator names of `catalog`'s walks that `kinds` (index for index with `member_sets()`, from
/// [`caller_grant_kinds`]) reaches under the caller-credential kind, in order, once each. Made once, with
/// the kinds.
fn caller_set_names(catalog: &CatalogPlan, kinds: &[Option<Arc<str>>]) -> Vec<Box<str>> {
    let mut names: Vec<Box<str>> = Vec::new();
    for (set, kind) in catalog.member_sets().values().zip(kinds) {
        let name = catalog_name(&set.kind);
        if kind.as_deref() == Some(crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND)
            && !names.iter().any(|held| **held == *name)
        {
            names.push(name.into());
        }
    }
    names
}

/// The operator name a provider-catalog walk is granted and priced under.
pub(crate) fn catalog_name(kind: &RouteKind) -> &str {
    match kind {
        RouteKind::NamedMemberSet(name) | RouteKind::DirectMember(name) => name,
    }
}

/// The walk holding an operator name ([`RequestRoutes::held`]).
#[derive(Clone, Copy)]
enum Held<'r> {
    /// A provider-catalog walk: its key and its member set.
    Catalog(&'r str, &'r super::provider_catalog::CatalogMemberSet),
    /// The seat's whole registration walk.
    Registration,
    /// A member group of the plane's own section.
    Section,
    /// One registered member on its own, by its index in the registration walk.
    Member(usize),
}

/// Immutable route metadata from root's selected generation. It grants no unit authority.
pub struct RequestRoutes {
    pub(crate) identity: Arc<()>,
    pub(crate) instance: String,
    scope_kind: Option<Arc<str>>,
    pub(crate) catalog: Option<Arc<CatalogPlan>>,
    pub(crate) registration: Option<Arc<SeatMemberSet>>,
    registrations: Option<Arc<crate::upstreams::ConfiguredUpstreams>>,
    pub(crate) section_member_sets: BTreeMap<String, SectionMemberSet>,
    /// The catalog's walks, in `catalog.member_sets()` order, each with its members' qualified names.
    pub(crate) catalog_lanes: Vec<WalkLanes>,
    /// The grant kind each catalog walk is reached under, index for index with `catalog_lanes`, fixed at
    /// construction: the seat's kind, or for a Caller-source walk (CALLER-KEY rule 3) the caller-credential kind,
    /// so only `allow_caller_credential` reaches it. Data, never a request-time branch.
    catalog_grant_kinds: Vec<Option<Arc<str>>>,
    /// The operator names of the catalog's Caller-source walks (each reached under the caller-credential
    /// kind in `catalog_grant_kinds`), fixed at construction: the names a key's `allow_caller_credential`
    /// can reach on this seat. Empty on a seat with no Caller-source member, which then judges nothing
    /// of it (CALLER-KEY rule 9).
    caller_sets: Vec<Box<str>>,
    /// The registration member set with its members' qualified names.
    pub(crate) registration_lanes: Option<WalkLanes>,
    /// Each registered member's own one-lane walk, index for index with the registration member set's
    /// `members`: what a selector naming that member alone walks.
    member_lanes: Vec<Arc<[Text]>>,
    /// Each registered member's index in the registration member set's `members`, by its operator name
    /// (the first member holding a name), made with the lanes: [`Self::held`] looks a member up.
    member_at: BTreeMap<Text, usize>,
    /// The section member sets, in `section_member_sets` order, each with its members' qualified names
    /// (index for index with the member set's `members`).
    pub(crate) section_lanes: Vec<WalkLanes>,
    /// Every operator name a member listing can show, sorted and once each, with the judgement each
    /// is listed by ([`Self::listed_for`]); made with the lanes.
    pub(crate) listed: Vec<ListedName>,
    /// Whether any walk holds a member ([`Self::walks_any_member`]); made with the lanes.
    pub(crate) walks_member: bool,
}

/// An operator name of a seat a member listing can show, and how admission judges a key's call of
/// it: `scoped` (a catalog walk, the registration walk or a registered member on its own) by the
/// key's scope, `group` (a member group) by its members' grants. A member may share its name with a
/// group; the name is then listed when either judgement approves it.
pub(crate) struct ListedName {
    pub(crate) name: Text,
    pub(crate) scoped: bool,
    pub(crate) group: bool,
}
impl RequestRoutes {
    pub fn new(
        instance: &str,
        scope_kind: Option<Arc<str>>,
        catalog: Option<Arc<CatalogPlan>>,
        registration: Option<Arc<SeatMemberSet>>,
    ) -> Result<Self, AdmissionError> {
        let crate::off_path::plane_request_admission::RouteLanes {
            catalog_lanes,
            registration_lanes,
            member_lanes,
            member_at,
        } = crate::off_path::plane_request_admission::route_lanes(
            instance,
            catalog.as_deref(),
            registration.as_deref(),
        )?;
        let catalog_grant_kinds = catalog
            .as_deref()
            .map(|catalog| caller_grant_kinds(catalog, scope_kind.as_ref()))
            .unwrap_or_default();
        let caller_sets = catalog
            .as_deref()
            .map(|catalog| caller_set_names(catalog, &catalog_grant_kinds))
            .unwrap_or_default();
        let mut routes = Self {
            identity: Arc::new(()),
            instance: instance.into(),
            scope_kind,
            catalog_grant_kinds,
            caller_sets,
            catalog,
            registration,
            registrations: None,
            section_member_sets: BTreeMap::new(),
            catalog_lanes,
            registration_lanes,
            member_lanes,
            member_at,
            section_lanes: Vec::new(),
            listed: Vec::new(),
            walks_member: false,
        };
        crate::off_path::plane_request_admission::index_names(&mut routes);
        Ok(routes)
    }

    /// The registration walk's own name, when the seat registers one.
    fn registration_walk(&self) -> Option<&str> {
        self.registration
            .as_deref()
            .map(|registration| registration.member_set.as_str())
    }

    /// Which walk holds the operator name `name`: the one lookup both admission and the
    /// current-key re-check resolve through. Names are tried in a fixed order: the provider
    /// catalog (until its planes register their members), the registration walk's own name, a
    /// member group, then one registered member on its own. The catalog, the registration walk
    /// and the groups never share a name (refused as the routes are built), so only a member
    /// can share a name with a group; the group the operator named wins.
    fn held(&self, name: &str) -> Option<Held<'_>> {
        if let Some(catalog) = &self.catalog {
            if let Some(walk) = catalog.select(name) {
                let set = catalog.member_sets().get_key_value(walk)?;
                return Some(Held::Catalog(set.0, set.1));
            }
        }
        if self.registration_walk() == Some(name) {
            return Some(Held::Registration);
        }
        if self.section_member_sets.contains_key(name) {
            return Some(Held::Section);
        }
        // Empty with no registration walk: no member is held then.
        self.member_at.get(name).copied().map(Held::Member)
    }

    /// The key's grants with the walk resolved for `domain` as that walk reaches it: a member
    /// walked on its own walks the registration walk confined to that member alone, judged on
    /// the member's own name (and the unit's selection), whatever the key holds of the
    /// registration walk's own name.
    fn walk_grants(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        domain: &RequestDomain,
    ) -> MemberGrants {
        self.member_walk_grants(key, selection, self.walked_member(domain.name()))
    }

    /// The registered member `name` walks on its own, by its index in the registration walk.
    fn walked_member(&self, name: &str) -> Option<usize> {
        match self.held(name) {
            Some(Held::Member(at)) => Some(at),
            _ => None,
        }
    }

    /// XC-F10 (docs/circuit-breaker.md, the failover member sets): the one section member set holding
    /// `name` when `name` is a registered member named on its own ([`Held::Member`]); `None` when
    /// it is any other name or sits in no set, or in more than one.
    fn member_set_holding(&self, name: &str) -> Option<&str> {
        self.walked_member(name)?;
        let mut holding = self
            .section_member_sets
            .iter()
            .filter(|(_, set)| set.members.iter().any(|member| member == name));
        let (set, _) = holding.next()?;
        holding.next().is_none().then_some(set.as_str())
    }

    /// The failover member set a member pinned on its own is walked over instead of alone, so a
    /// twin can take a call it cannot: `member_set_holding`, only when `key` may walk that set and
    /// reach the member in it. Otherwise `None` and the member walks alone, so a pin never
    /// reaches what the key's grants do not.
    fn failover_member_set(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
    ) -> Option<&str> {
        let set = self.member_set_holding(name)?;
        (self.section_walk_admits(key, selection, set)
            && self.section_member_admits(key, selection, set, name))
        .then_some(set)
    }

    /// [`Self::walk_grants`] for a domain already resolved: `member` is the registered member it
    /// walks on its own ([`Self::walked_member`]), judged on that member's own name.
    fn member_walk_grants(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        member: Option<usize>,
    ) -> MemberGrants {
        let mut grants = self.member_grants(key, selection);
        let named = member.and_then(|at| {
            let registration = self.registration.as_ref()?;
            Some((at, &*registration.members.get(at)?.upstream))
        });
        if let (Some((at, name)), Some((walk, _))) = (named, &self.registration_lanes) {
            let lanes = &self.member_lanes[at];
            let reached = self.scope_admits(key, selection, name)
                && lanes.iter().all(|lane| {
                    selection.is_none_or(|selected| selected.grants_member(walk, lane))
                });
            if reached {
                grants.insert(walk.clone(), Arc::clone(lanes));
            } else {
                grants.remove(walk.as_str());
            }
        }
        grants
    }

    /// The operator names of this seat a member listing shows `key`: exactly the names admission
    /// approves the key's call of (the same Approve judgement as [`Self::scope_admits`]), never
    /// more. A catalog walk, the registration walk, a member group and a registered member on its
    /// own are each judged on their own name: a member set grant lists the member set and not the members it
    /// routes (a member group gated on its members, R5, is listed when any member is granted).
    ///
    /// Sorted, each name once, read off the names made with the lanes: the listing builds no
    /// buffer of its own.
    pub fn listed_for<'r>(&'r self, key: &'r VirtualKey) -> impl Iterator<Item = String> + 'r {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "operator view: one String per listed name a member listing shows, bounded by the seat's configured names"
            )
        )]
        self.listed
            .iter()
            .filter(move |listed| {
                (listed.scoped && self.listed_admits(key, &listed.name))
                    || (listed.group && self.section_member_set_admits(key, None, &listed.name))
            })
            .map(|listed| listed.name.as_str().to_owned())
    }

    /// Approve's reach half, judged before the plane sees the request (DESIGN-REFINE GS-1): whether
    /// `key` may call some operator name of this seat. A key whose grant of the seat's kind lists
    /// names reaches only the names [`Self::listed_for`] would show it, so a list naming none of
    /// this seat's names reaches nothing here and its request is refused 403 before the plane
    /// judges its shape, as the walk would refuse it after. A key that reaches every item of the
    /// kind (`["*"]`), one that holds no grant of it (the kind judgement decides that key), and a
    /// seat that declares no kind are not judged here. Resolve the caller's named grants through
    /// the same lookup as the walk, without enumerating the seat's catalog.
    #[must_use]
    pub(crate) fn reaches_any(&self, key: &VirtualKey) -> bool {
        let Some(kind) = self.scope_kind.as_deref() else {
            return true;
        };
        let grants = crate::plane_grants::grant::Grants::of(key);
        if !grants.holds_kind(kind) || grants.reaches_every(kind) {
            return true;
        }
        key.allowed_scopes
            .as_deref()
            .unwrap_or_default()
            .iter()
            .filter(|scope| scope.kind == kind)
            .any(|scope| match self.held(&scope.value) {
                Some(Held::Section) => self.section_member_set_admits(key, None, &scope.value),
                Some(Held::Catalog(..) | Held::Registration | Held::Member(_)) => true,
                None => false,
            })
    }

    /// BYOK K1: whether `key`'s caller-credential grant (`allow_caller_credential`) reaches a
    /// Caller-source walk of this seat: the grant that walk is judged by ([`Self::member_grants`]), so
    /// Approve's kind and reach halves let such a key on to the walk, which then admits it to exactly the
    /// sets it names. A seat with no Caller-source walk answers `false` (the scan over no set; no feature test, KC3).
    #[must_use]
    pub(crate) fn reaches_a_caller_set(&self, key: &VirtualKey) -> bool {
        crate::plane_grants::grant::Grants::of(key).reaches_any(
            crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND,
            |item| self.caller_sets.iter().any(|set| **set == *item),
        )
    }

    /// The operator names of this seat's Caller-source member sets (BYOK K4: what a minted
    /// `allow_caller_credential` may name on the live configuration), in catalog order.
    pub fn caller_source_sets(&self) -> impl Iterator<Item = &str> + '_ {
        self.caller_sets.iter().map(|set| &**set)
    }

    /// Whether this seat's one walk holds any member to route to, whichever source lent it (the
    /// registration walk, a member group or, for a plane that states wire formats, the provider
    /// catalog its declared members feed).
    #[must_use]
    pub fn walks_any_member(&self) -> bool {
        self.walks_member
    }

    /// Whether `key` may use the operator domain `name` (K2). A declared kind checks the
    /// key's grant of that kind (deny by default: a kind the key is not granted reaches
    /// nothing). With no declared kind, a keyed unit is admitted only by its own non-empty
    /// authorized selection, which then narrows the walk to the selected tuples; `None` never
    /// means allow.
    /// The admission walk and the current-key re-check both use this one rule, and it is the
    /// one Approve judgement ENTITLE answers by ([`crate::plane_grants::grant`]).
    fn scope_admits(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
    ) -> bool {
        self.scope_admits_as(key, selection, self.scope_kind.as_deref(), name)
    }

    /// Whether `key`'s grant reaches `name`, a name no route of this seat holds (v1.5.5
    /// judged the grant before anything else was said of the name). A resource selection
    /// grants only its selected tuples, and an unheld name is none of them, so under a selection
    /// it is never reached; otherwise the key's grant of the seat's declared kind decides (deny
    /// by default: no declared kind reaches nothing). This agrees with the walk's own judgement of
    /// a held name the same key may not use, so the two answer alike.
    fn grant_reaches_unheld(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        name: &str,
    ) -> bool {
        selection.is_none() && approves(key, self.scope_kind.as_deref(), name)
    }

    /// Whether this seat's plane is the fallback plane (the one plane v1.5.5 shipped, whose
    /// unqualified lanes are core's member set table): only there does a name no route holds
    /// meet 1.5.5's `no_rate`. No other plane ever answered it, so an unheld name there stays not
    /// found.
    fn prices_unheld_names(&self) -> bool {
        super::registry::plane_decl_for(&self.instance).is_some_and(|decl| decl.fallback)
    }

    /// [`Self::scope_admits`] under grant kind `kind` (a catalog walk's own, `catalog_grant_kinds`).
    fn scope_admits_as(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
        kind: Option<&str>,
        name: &str,
    ) -> bool {
        match selection {
            Some(selected) => {
                selected.scope_allowed(key)
                    && kind.is_none_or(|kind| approves(key, Some(kind), name))
            }
            None => approves(key, kind, name),
        }
    }

    /// Whether a member listing shows `key` the scoped name `name`: by the grant the walk of that name is reached
    /// under, as the walk judges it (CALLER-KEY rule 3): a Caller-source set by `allow_caller_credential` alone, any
    /// other name by the key's grant of the seat's kind ([`Self::key_admits`]).
    fn listed_admits(&self, key: &VirtualKey, name: &str) -> bool {
        if self.caller_sets.iter().any(|set| **set == *name) {
            approves(
                key,
                Some(crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND),
                name,
            )
        } else {
            self.key_admits(key, name)
        }
    }

    /// The key's own grant of `name` in this seat's declared kind. With no declared kind, no
    /// key holds it.
    fn key_admits(&self, key: &VirtualKey, name: &str) -> bool {
        approves(key, self.scope_kind.as_deref(), name)
    }

    /// Approve's item half before the plane names the item (DESIGN-REFINE GS-1): whether `key`'s
    /// grant of this seat's kind names at least one item this seat's walk holds, by the walk's own
    /// lookups (`held`, and a member-granted section member set's members). A key whose list names none
    /// of them can reach nothing here whatever the request asks for, so it is refused before the
    /// plane judges the request's shape. A key holding no grant of the seat's kind, and a seat
    /// that declares none, are left to the kind half (`grant::holds_kind`) and the walk.
    pub(crate) fn names_a_held_item(&self, key: &VirtualKey) -> bool {
        self.scope_kind.as_deref().is_none_or(|kind| {
            let grants = crate::plane_grants::grant::Grants::of(key);
            !grants.holds_kind(kind)
                || grants.reaches_any(kind, |item| {
                    self.held(item).is_some() || self.section_member_named(item)
                })
        })
    }

    // Catalog and registration walks are ordinary member set/direct scope. Member-granted member sets are
    // the section member sets, granted per member in `section_grants` (#108, R5).
    fn member_grants(
        &self,
        key: &VirtualKey,
        selection: Option<&SelectedResources>,
    ) -> MemberGrants {
        let allowed = |name: &str| self.scope_admits(key, selection, name);
        let selected = |walk: &str, member: &str| {
            selection.is_none_or(|selected| selected.grants_member(walk, member))
        };
        let mut grants = MemberGrants::new();
        if let Some(catalog) = &self.catalog {
            // `catalog_lanes` was read off this same immutable catalog, walk for walk.
            for ((set, (walk, lanes)), kind) in catalog
                .member_sets()
                .values()
                .zip(&self.catalog_lanes)
                .zip(&self.catalog_grant_kinds)
            {
                if !self.scope_admits_as(key, selection, kind.as_deref(), catalog_name(&set.kind)) {
                    continue;
                }
                let members = granted(lanes, |_, lane| selected(walk.as_str(), lane.as_str()));
                if !members.is_empty() {
                    grants.insert(walk.clone(), members);
                }
            }
        }
        if let (Some(registered), Some((set, lanes))) =
            (self.registration_walk(), &self.registration_lanes)
        {
            if allowed(registered) {
                let members = granted(lanes, |_, lane| selected(set.as_str(), lane.as_str()));
                if !members.is_empty() {
                    grants.insert(set.clone(), members);
                }
            }
        }
        self.section_grants(key, selection, &mut grants);
        grants
    }
    /// The one walk a forwarded selector routes on: its domain (the name the plane forwarded) and
    /// the walk's key. Every name resolves through [`Self::held`]; a member named on its own walks
    /// the registration walk, confined to it by [`Self::walk_grants`].
    fn resolve(&self, selector: Option<&str>) -> Result<(RequestDomain, String), AdmissionError> {
        let Some(name) = selector else {
            return self.unnamed();
        };
        let walk = match self.held(name).ok_or(AdmissionError::Route)? {
            Held::Catalog(walk, set) => {
                return Ok((
                    RequestDomain::Named(catalog_name(&set.kind).into()),
                    walk.into(),
                ));
            }
            Held::Section => name,
            Held::Registration | Held::Member(_) => {
                self.registration_walk().ok_or(AdmissionError::Route)?
            }
        };
        Ok((RequestDomain::Named(name.into()), walk.into()))
    }

    /// The walk a request naming no member resolves to: the configured registration default
    /// when it registers a member; else, on a seat whose provider catalog holds exactly one walk,
    /// that sole walk, resolved as if the request had named it (a caller that names no member
    /// selects the sole member; several require an explicit name). Nothing else is a default: a
    /// seat with neither refuses the route. A registration walk that registers no member is no
    /// default (RULING NO-DEFAULT-ROUTE): a verified caller naming nothing there has asked for
    /// nothing that exists, so it is answered not found (Route), never "not granted" (Scope).
    /// A default that registers a member and is not granted to the key stays Scope (the walk's
    /// grant check), and a named walk resolves through [`Self::resolve`] unchanged.
    fn unnamed(&self) -> Result<(RequestDomain, String), AdmissionError> {
        let registered = self
            .registration_lanes
            .as_ref()
            .is_some_and(|(_, lanes)| !lanes.is_empty());
        let sole = self
            .catalog
            .as_ref()
            .map(|catalog| catalog.member_sets())
            .filter(|sets| sets.len() == 1)
            .and_then(|sets| sets.iter().next());
        match (registered, sole, self.registration_walk()) {
            (false, Some((walk, set)), _) => Ok((
                RequestDomain::Named(catalog_name(&set.kind).into()),
                walk.clone(),
            )),
            #[cfg_attr(
                not(test),
                expect(
                    clippy::disallowed_methods,
                    reason = "sized by the configured registration walk name; the domain and walk key are the admission's owned answer"
                )
            )]
            (true, _, Some(registered)) => Ok((
                RequestDomain::Named(registered.to_owned()),
                registered.to_owned(),
            )),
            (false, None, _) | (true, _, None) => Err(AdmissionError::Route),
        }
    }
}

/// The runtime retains this with the actual FarEnd/Pass pair. It is never made from a UnitKey.
#[derive(Clone)]
pub struct RequestWalk {
    context: InvocationContext,
    identity: Arc<()>,
}
impl RequestWalk {
    pub(in crate::plane_driver) fn new(
        context: &InvocationContext,
    ) -> Result<Self, AdmissionError> {
        if !context.is_live() {
            return Err(AdmissionError::Stale);
        }
        Ok(Self {
            context: context.clone(),
            identity: Arc::new(()),
        })
    }
    pub fn accepts(&self, context: &InvocationContext) -> bool {
        self.context.same_unit(context) && self.context.is_live()
    }
}

/// Linear ownership of the one registered pre-money invocation.
pub struct RequestAllocation {
    context: InvocationContext,
    key: Arc<VirtualKey>,
    cost: Arc<CostBasis>,
    arrived: u64,
    selection: Option<Arc<SelectedResources>>,
    /// The governance book whose `on_exhaust: downgrade` budgets re-route a forwarded walk
    /// ([`Self::with_downgrades`]); `None` re-routes nothing.
    downgrades: Option<Arc<GovState>>,
    /// The unit's route charges a money unit (DESIGN-REFINE MONEY-DECLARED-UNITS): its one
    /// admission judges a price and a budget. `false` only by [`Self::counted`].
    charges: bool,
    /// The fee units the unit's route charges (designer 1A CHANGE (a)): its admission fee is the
    /// sum of their fees, and its budget downgrade read judges that fee. Every fee unit until told
    /// otherwise by [`Self::charging`] (fails closed, as a route that states no charges).
    fee_units: busbar_kernel_ledger::cost::FeeUnits,
    /// A member it pins walks that member alone, never its failover member set (`pin_alone`).
    pinned_alone: bool,
    fleet_admission: Option<tokio::sync::OwnedMutexGuard<()>>,
    armed: bool,
}
impl RequestAllocation {
    pub fn new(
        context: InvocationContext,
        cost: Arc<CostBasis>,
        arrived: u64,
    ) -> Result<Self, AdmissionError> {
        if !context.is_live() {
            return Err(AdmissionError::Stale);
        }
        let key = context
            .principal()
            .cloned()
            .ok_or(AdmissionError::Principal)?;
        context.admission_phase().change(REGISTERED, RESOLVING)?;
        let _ = context
            .admission_phase()
            .terms
            .set((Arc::clone(&cost), arrived));
        Ok(Self {
            context,
            key,
            cost,
            arrived,
            selection: None,
            downgrades: None,
            charges: true,
            fee_units: busbar_kernel_ledger::cost::FeeUnits::EVERY,
            pinned_alone: false,
            fleet_admission: None,
            armed: true,
        })
    }
    pub fn context(&self) -> &InvocationContext {
        &self.context
    }
    /// Honour `on_exhaust: downgrade` on this unit's forwarded walk, judged by `governance` (the
    /// book that will admit it): see [`Self::downgraded`].
    pub fn with_downgrades(mut self, governance: Arc<GovState>) -> Self {
        self.downgrades = Some(governance);
        self
    }
    /// A member this unit pins (W_UPSTREAM) walks that member alone, never its failover member set: a
    /// request whose credential was issued for one member, or that names its member (W_MEMBER).
    pub(crate) fn pin_alone(&mut self) {
        self.pinned_alone = true;
    }
    /// A counted unit: its route charges no money unit
    /// ([`crate::auth::route_record::RouteRecord::charges_money`]). Its admission judges its grant,
    /// its limits and its record, never a price or a budget, and no budget downgrade moves its walk.
    /// Every allocation charges until told so here (fails closed).
    #[must_use]
    pub fn counted(mut self) -> Self {
        self.charges = false;
        self
    }
    /// The fee units the unit's route charges ([`crate::auth::route_record::RouteRecord::fee_units`]),
    /// read once from its record.
    #[must_use]
    pub fn charging(mut self, units: busbar_kernel_ledger::cost::FeeUnits) -> Self {
        self.fee_units = units;
        self
    }
    /// BUDGET-FLEET-CAP: before the plane's admission callback runs, top up this node's fleet
    /// credit on every capped bucket of the unit's key, so the synchronous admission finds it.
    /// The allocation carries the claim lock until its monetary admission completes or it is
    /// cancelled, so concurrent preparations cannot promise the same available credit.
    pub async fn prepare_fleet_caps(&mut self) {
        if self.fleet_admission.is_some() {
            return;
        }
        if let Some(governance) = &self.downgrades {
            // THE SWITCH (E3, B5 part B, one-way): admission makes no store call. It opens this
            // node's lease in memory; the tick renews grants into it ahead of use.
            governance.open_fleet_leases(&self.cost, &self.key, self.arrived);
        }
    }
    /// Bind this native unit's authorized resource selection: its walk grants become the
    /// selected tuples' own targets, and a registration outside them is refused (K2).
    pub fn with_selection(mut self, selected: Arc<SelectedResources>) -> Self {
        self.selection = Some(selected);
        self
    }
    pub fn forward(
        self,
        routes: &RequestRoutes,
        walk: &RequestWalk,
        selector: Option<&str>,
    ) -> Result<RequestMemberSetReceipt, AdmissionError> {
        if !walk.accepts(&self.context) {
            return Err(AdmissionError::Stale);
        }
        // A name no route holds is judged as v1.5.5 judged it: the key's grant first
        // (outside it the answer is the same 403 a withheld known name gets, so a
        // key never learns whether a name it may not use exists), then the rate card (`no_rate`),
        // and only then not found.
        let (domain, key) = routes
            .resolve(selector)
            .map_err(|error| match (error, selector) {
                (AdmissionError::Route, Some(name))
                    if !routes.grant_reaches_unheld(&self.key, self.selection.as_deref(), name) =>
                {
                    AdmissionError::Scope
                }
                (AdmissionError::Route, Some(name)) if self.unpriced(routes, name) => {
                    AdmissionError::NoRate
                }
                (error, _) => error,
            })?;
        // XC-F10: a member pinned on its own walks its failover member set when the key reaches the
        // set, offered first (`RequestMemberSetReceipt::first`), so a twin can take the call.
        let in_set = selector.filter(|_| !self.pinned_alone).and_then(|name| {
            routes
                .failover_member_set(&self.key, self.selection.as_deref(), name)
                .map(|set| (name, set))
        });
        let key = in_set.map_or(key, |(_, set)| set.into());
        let first = in_set.map(|(name, _)| Box::<str>::from(name));
        let mut receipt = self.resolve(routes, domain, Some((walk.clone(), key)))?;
        receipt.first = first;
        Ok(receipt)
    }
    /// v1.5.5's ALL-OR-NOTHING pricing, fail-closed arm (`governance_guard`,
    /// ingress/mod.rs:376-390), asked only of a name no route holds: with a rate card in force on
    /// this seat's plane, a name those rates do not price is `no_rate` (400), never not found.
    /// Asked only once the key's grant reaches the name ([`Self::forward`] judges the grant first,
    /// as 1.5.5 did), and only on the fallback plane's seat
    /// ([`RequestRoutes::prices_unheld_names`]). A counted unit is priced at nothing, so no name is
    /// unpriced for it.
    fn unpriced(&self, routes: &RequestRoutes, name: &str) -> bool {
        if !self.charges || !routes.prices_unheld_names() {
            return false;
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "cold refusal path: once per request naming a name no route holds, sized by the configured instance name and the caller's name"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "cold refusal path: once per request naming a name no route holds, sized by the configured instance name and the caller's name"
            )
        )]
        let lane = format!("{}{PLANE_LANE_SEP}{name}", routes.instance);
        self.cost.lane_unpriced(&lane)
    }
    pub fn local(self, routes: &RequestRoutes) -> Result<RequestMemberSetReceipt, AdmissionError> {
        self.resolve(routes, RequestDomain::Local, None)
    }
    fn resolve(
        mut self,
        routes: &RequestRoutes,
        domain: RequestDomain,
        walk: Option<(RequestWalk, String)>,
    ) -> Result<RequestMemberSetReceipt, AdmissionError> {
        if !self.context.is_live() || self.context.instance() != routes.instance {
            return Err(AdmissionError::Stale);
        }
        let selection = self.selection.as_deref();
        let grants = if let Some((_, walk_key)) = &walk {
            let grants = routes.walk_grants(&self.key, selection, &domain);
            if !grants.contains_key(walk_key.as_str()) {
                return Err(AdmissionError::Scope);
            }
            grants
        } else {
            MemberGrants::new()
        };
        // Only a forwarded walk is re-routed; the route it asked for stays acceptable to a
        // later FORWARD of the same session (`AdmittedRequest::accepts_route`). A moved walk
        // reaches what the key's grants reach of the walk it moved to, never of the one asked.
        let (domain, walk, asked, grants) = match walk {
            Some((walk, key)) => match self.downgraded(routes, &domain) {
                Some((to, to_key)) => {
                    let grants = routes.walk_grants(&self.key, selection, &to);
                    (to, Some((walk, to_key)), Some((domain, key)), grants)
                }
                None => (domain, Some((walk, key)), None, grants),
            },
            None => (domain, None, None, grants),
        };
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_macros,
                reason = "once per admitted member-set receipt, sized by the configured instance name and the configured name the walk resolved on"
            )
        )]
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per admitted member-set receipt, sized by the configured instance name and the configured name the walk resolved on"
            )
        )]
        let member_set = format!("{}{PLANE_LANE_SEP}{}", routes.instance, domain.name());
        self.context.admission_phase().change(RESOLVING, READY)?;
        self.armed = false;
        Ok(RequestMemberSetReceipt {
            context: self.context.clone(),
            key: self.key.clone(),
            routes: routes.identity.clone(),
            grants: Arc::new(grants),
            cost: self.cost.clone(),
            arrived: self.arrived,
            member_set,
            domain,
            walk,
            asked,
            command: None,
            selection: self.selection.clone(),
            charges: self.charges,
            fee_units: self.fee_units,
            estimates: super::usage::UnitEstimates::default(),
            hold: super::port_upstream::RoutedHold::Unrouted,
            first: None,
            _fleet_admission: self.fleet_admission.take(),
            armed: true,
        })
    }

    /// `on_exhaust: downgrade` (docs/configuration.md "Budgets that teach"): while admission on
    /// the walk's member set would refuse the unit on a budget that declared a downgrade
    /// ([`GovState::budget_downgrade`]), the walk moves to the `downgrade_to` member set, so its
    /// members, its hooks and its one admission are that member set's and the charge lands on that
    /// member set's buckets. A hop is taken only to a member set this seat routes whose walk the key's
    /// grants reach with at least one member ([`RequestRoutes::walk_grants`], the same rule the
    /// asked walk passed): a downgrade never routes a key into a member set it may not use, nor into
    /// one with no member it may reach. A hop to a member set the chain already walked ends it
    /// (cycle-bounded: each hop names a member set not walked before). Where the chain ends, the unit
    /// stays: if that member set is still exhausted, its admission refuses it with the plain budget
    /// refusal naming it, and nothing is charged. `None`: the walk stays on the member set it asked for.
    fn downgraded(
        &self,
        routes: &RequestRoutes,
        asked: &RequestDomain,
    ) -> Option<(RequestDomain, String)> {
        // DECIDE-ONCE 4/8: rates whose budgets declare no `on_exhaust: downgrade` (decided once
        // when they were resolved) cannot answer a downgrade, so the read is absent here: the
        // key's chain is resolved once, by the admission's plan, never also up front.
        let governance = self
            .downgrades
            .as_ref()
            .filter(|_| self.charges && self.cost.declares_downgrade())?;
        let selection = self.selection.as_deref();
        // The hops taken, in order: the chain has walked the asked member set and each of theirs, and
        // the last is where the unit moves. Each member set is read by its plane and its name, never
        // joined into a qualified name.
        let mut hops = smallvec::SmallVec::<[(RequestDomain, String); 4]>::new();
        loop {
            let at = hops.last().map_or(asked, |(domain, _)| domain);
            let Some(to) = governance.budget_downgrade(
                &self.cost,
                &self.key,
                &routes.instance,
                at.name(),
                self.fee_units,
                self.arrived,
            ) else {
                break;
            };
            let walked = |name: &str| {
                asked.name() == name || hops.iter().any(|(domain, _)| domain.name() == name)
            };
            if walked(&to) {
                break;
            }
            let Ok((next, next_walk)) = routes.resolve(Some(&*to)) else {
                break;
            };
            if walked(next.name())
                || !routes
                    .walk_grants(&self.key, selection, &next)
                    .contains_key(next_walk.as_str())
            {
                break;
            }
            hops.push((next, next_walk));
        }
        hops.pop()
    }
}
impl Drop for RequestAllocation {
    fn drop(&mut self) {
        if self.armed {
            self.context.admission_phase().end();
        }
    }
}

/// Route resolution on the live allocation, consumed before acquiring any monetary grant.
pub struct RequestMemberSetReceipt {
    context: InvocationContext,
    key: Arc<VirtualKey>,
    routes: Arc<()>,
    grants: Arc<MemberGrants>,
    cost: Arc<CostBasis>,
    arrived: u64,
    member_set: String,
    domain: RequestDomain,
    walk: Option<(RequestWalk, String)>,
    /// The route the FORWARD asked for, when a budget downgrade moved the walk off it.
    asked: Option<(RequestDomain, String)>,
    command: Option<SelectedCommand>,
    selection: Option<Arc<SelectedResources>>,
    /// The unit's route charges a money unit ([`RequestAllocation::counted`]).
    charges: bool,
    /// The fee units the unit's route charges ([`RequestAllocation::charging`]).
    fee_units: busbar_kernel_ledger::cost::FeeUnits,
    /// The unit of work's estimates, known when its money is asked: its admission holds them on
    /// every budget of a unit they reach. Empty until the session states them.
    estimates: super::usage::UnitEstimates,
    /// The member the walk chose before the money is asked: the admission holds the estimates at
    /// its price on every spend budget. Unrouted until the session chooses.
    hold: super::port_upstream::RoutedHold,
    /// XC-F10: the member a pinned walk of its failover member set offers first; `None` on every other walk.
    first: Option<Box<str>>,
    // Released with CommittingRequest after synchronous admission, before provider work.
    _fleet_admission: Option<tokio::sync::OwnedMutexGuard<()>>,
    armed: bool,
}
impl RequestMemberSetReceipt {
    /// The member this walk of a failover member set offers first: the member the request pinned
    /// (W_UPSTREAM), when admission walks the set holding it (`RequestRoutes::failover_member_set`).
    pub fn first(&self) -> Option<&str> {
        self.first.as_deref()
    }
    pub fn member_set(&self) -> &str {
        &self.member_set
    }
    pub fn domain(&self) -> &RequestDomain {
        &self.domain
    }
    pub fn member_grants(&self) -> &MemberGrants {
        &self.grants
    }
    /// The receipt's grants, shared: a unit route that confines its walk to them holds this
    /// same map, never a copy.
    pub fn shared_member_grants(&self) -> &Arc<MemberGrants> {
        &self.grants
    }
    pub fn walk_key(&self) -> Option<&str> {
        self.walk.as_ref().map(|(_, key)| key.as_str())
    }
    /// The member set name a budget downgrade moved the walk to (`on_exhaust: downgrade`), if one did.
    pub fn downgraded(&self) -> Option<&str> {
        self.asked.as_ref().map(|_| self.domain.name())
    }
    /// The unit of work's estimates, known before its money is asked. Only the request's own
    /// admission step sets them.
    pub(in crate::plane_driver) fn estimate(&mut self, estimates: super::usage::UnitEstimates) {
        self.estimates = estimates;
    }
    /// The member the walk chose before the money is asked. Only the request's own admission step
    /// sets it.
    pub(in crate::plane_driver) fn hold(&mut self, hold: super::port_upstream::RoutedHold) {
        self.hold = hold;
    }
    pub fn begin(mut self) -> Result<CommittingRequest, AdmissionError> {
        if !self.context.is_live() {
            return Err(AdmissionError::Stale);
        }
        self.context.admission_phase().change(READY, COMMITTING)?;
        self.armed = false;
        Ok(CommittingRequest {
            route: self,
            armed: true,
        })
    }
}
impl Drop for RequestMemberSetReceipt {
    fn drop(&mut self) {
        if self.armed {
            self.context.admission_phase().end();
        }
    }
}

/// The sole winner may acquire and install a grant. Drop keeps host effects closed.
pub struct CommittingRequest {
    route: RequestMemberSetReceipt,
    armed: bool,
}
impl CommittingRequest {
    pub fn context(&self) -> &InvocationContext {
        &self.route.context
    }
    pub fn key(&self) -> &Arc<VirtualKey> {
        &self.route.key
    }
    pub fn cost(&self) -> &Arc<CostBasis> {
        &self.route.cost
    }
    pub fn member_set(&self) -> &str {
        &self.route.member_set
    }
    pub fn arrived(&self) -> u64 {
        self.route.arrived
    }
    /// Whether the unit's route charges a money unit: `false` is a counted unit, admitted with no
    /// price and no budget judged ([`RequestAllocation::counted`]).
    pub fn charges_money(&self) -> bool {
        self.route.charges
    }
    /// The fee units the unit's route charges ([`RequestAllocation::charging`]).
    pub fn fee_units(&self) -> busbar_kernel_ledger::cost::FeeUnits {
        self.route.fee_units
    }
    /// The unit of work's estimates (design d): what its admission reserves on every budget of a
    /// unit they reach. Empty: none known, so the unit's budgets of a unit are settle-only.
    pub fn estimates(&self) -> &super::usage::UnitEstimates {
        &self.route.estimates
    }
    /// The member the walk chose before the money: the price its admission holds the estimates at
    /// on every spend budget.
    pub fn hold(&self) -> &super::port_upstream::RoutedHold {
        &self.route.hold
    }
    pub fn unit(&self) -> UnitKey {
        UnitKey::new(self.route.context.unit())
    }
    pub fn is_live(&self) -> bool {
        self.context().is_live() && self.context().admission_phase().at(COMMITTING)
    }
    pub(in crate::plane_driver) fn accepts_governance(&self, governance: &GovState) -> bool {
        self.context().signed_authority().is_none_or(|proof| {
            proof.belongs_to(governance) && Arc::ptr_eq(proof.original_key(), self.key())
        })
    }
    pub(in crate::plane_driver) fn admitted(
        self,
        money: Arc<UnitMoney>,
        grant: Arc<AdmitGrant>,
        governance: Arc<GovState>,
        book: Arc<()>,
        open: Arc<()>,
    ) -> Result<AdmittedRequest, AdmissionError> {
        if !self.is_live() {
            return Err(AdmissionError::Stale);
        }
        if !Arc::ptr_eq(&money.key, self.key())
            || !Arc::ptr_eq(&money.cost, self.cost())
            || money.member_set.as_ref() != self.member_set()
            || money.arrived != self.arrived()
            || money.charge != *grant.charge()
            || money.charge.chain().is_none()
        {
            return Err(AdmissionError::Money);
        }
        self.finish(money, grant, governance, book, open, true)
    }

    /// The money owner calls this only while its existing live-parent/child transaction is held.
    /// The child's routing domain cannot replace the parent's monetary scope or create a grant.
    pub(in crate::plane_driver) fn admitted_child(
        self,
        parent: &super::money::ParentMoney,
        money: Arc<UnitMoney>,
        grant: Arc<AdmitGrant>,
        governance: Arc<GovState>,
        book: Arc<()>,
        open: Arc<()>,
    ) -> Result<AdmittedRequest, AdmissionError> {
        if !self.is_live() {
            return Err(AdmissionError::Stale);
        }
        if money.key.as_ref() != self.key().as_ref()
            || !Arc::ptr_eq(&money.cost, self.cost())
            || !parent.matches_child_money(&money, &grant)
        {
            return Err(AdmissionError::Money);
        }
        self.finish(money, grant, governance, book, open, false)
    }

    /// `own_hold`: the admission owns its grant (a child shares its parent's and never re-holds
    /// it).
    fn finish(
        mut self,
        money: Arc<UnitMoney>,
        grant: Arc<AdmitGrant>,
        governance: Arc<GovState>,
        book: Arc<()>,
        open: Arc<()>,
        own_hold: bool,
    ) -> Result<AdmittedRequest, AdmissionError> {
        if !self.accepts_governance(&governance) {
            return Err(AdmissionError::Principal);
        }
        self.context()
            .admission_phase()
            .change(COMMITTING, ADMITTED)?;
        self.armed = false;
        Ok(AdmittedRequest {
            context: self.context().clone(),
            routes: self.route.routes.clone(),
            grants: self.route.grants.clone(),
            domain: self.route.domain.clone(),
            walk: self.route.walk.clone(),
            asked: self.route.asked.clone(),
            command: self.route.command.clone(),
            selection: self.route.selection.clone(),
            charges: self.route.charges,
            estimates: self.route.estimates.clone(),
            own_hold,
            money,
            grant,
            governance,
            book,
            open,
        })
    }
}
impl Drop for CommittingRequest {
    fn drop(&mut self) {
        if self.armed {
            self.context().admission_phase().end();
        }
    }
}

/// Retains the actual installed Open, captured grant and checked invocation; clones share authority.
#[derive(Clone)]
pub struct AdmittedRequest {
    context: InvocationContext,
    routes: Arc<()>,
    grants: Arc<MemberGrants>,
    domain: RequestDomain,
    walk: Option<(RequestWalk, String)>,
    asked: Option<(RequestDomain, String)>,
    command: Option<SelectedCommand>,
    selection: Option<Arc<SelectedResources>>,
    /// The unit's route charges a money unit ([`RequestAllocation::counted`]).
    charges: bool,
    /// The unit of work's estimates, as its admission held them: each member its walk takes
    /// re-holds them at that member's price ([`Self::rehold`]).
    estimates: super::usage::UnitEstimates,
    /// The admission owns its grant's hold; a child sharing its parent's never re-holds it.
    own_hold: bool,
    money: Arc<UnitMoney>,
    grant: Arc<AdmitGrant>,
    governance: Arc<GovState>,
    book: Arc<()>,
    open: Arc<()>,
}
impl AdmittedRequest {
    /// The walk took the member priced on `lane`: the admission's hold is re-held at its price (a
    /// top-up or a release), refused as its spend budget refuses. A unit that charges no money, a
    /// child, and an admission held at no member keep what they hold.
    #[expect(
        clippy::result_large_err,
        reason = "LimitBlocked is a public enum matched repo-wide; boxing it is a pt2 row"
    )]
    pub(in crate::plane_driver) fn rehold(
        &self,
        lane: &str,
    ) -> Result<(), crate::governance::LimitBlocked> {
        if !self.own_hold || !self.charges || !self.grant.follows_member() {
            return Ok(());
        }
        let mut estimates = smallvec::SmallVec::<[(&str, busbar_contract::count::Count); 8]>::new();
        estimates.extend(self.estimates.each());
        self.governance.rehold(
            &self.money.cost,
            &self.money.key,
            &self.grant,
            &self.money.member_set,
            self.money.arrived,
            &estimates,
            crate::governance::HoldAt::Member(lane),
        )
    }
    /// Same original monetary and invocation ownership, including after effects retire.
    /// This comparison grants no new admission and cannot be satisfied by a reused unit number.
    pub fn same_admission(&self, other: &Self) -> bool {
        self.context.same_unit(&other.context)
            && Arc::ptr_eq(&self.book, &other.book)
            && Arc::ptr_eq(&self.open, &other.open)
            && Arc::ptr_eq(&self.grant, &other.grant)
            && Arc::ptr_eq(&self.governance, &other.governance)
            && Arc::ptr_eq(&self.money, &other.money)
            && Arc::ptr_eq(&self.routes, &other.routes)
            && match (self.registered_command(), other.registered_command()) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }

    /// The original signed verification of this exact registered request, never a key lookup.
    pub fn signed_authority(
        &self,
    ) -> Option<&crate::governance::current_credential::VerifiedKeyAuthority> {
        self.is_live()
            .then(|| self.context.signed_authority())
            .flatten()
            .map(Arc::as_ref)
    }
    pub fn context(&self) -> &InvocationContext {
        &self.context
    }
    pub fn unit(&self) -> UnitKey {
        UnitKey::new(self.context.unit())
    }
    pub fn key(&self) -> &Arc<VirtualKey> {
        &self.money.key
    }
    pub fn cost(&self) -> &Arc<CostBasis> {
        &self.money.cost
    }
    pub fn member_set(&self) -> &str {
        &self.money.member_set
    }
    /// Share the admitted walk with retained audit inputs without copying its bytes.
    pub fn member_set_text(&self) -> Text {
        Text::Shared(self.money.member_set.clone())
    }
    pub fn arrived(&self) -> u64 {
        self.money.arrived
    }
    /// Whether the unit's route charges a money unit: `false` is a counted unit, never priced.
    pub fn charges_money(&self) -> bool {
        self.charges
    }
    pub fn domain(&self) -> &RequestDomain {
        &self.domain
    }
    pub fn member_grants(&self) -> &MemberGrants {
        &self.grants
    }
    pub fn charge(&self) -> &crate::governance::FeeCharge {
        &self.money.charge
    }
    /// THE PAYER OF A RUN this request opens (RUN-ONCE-WIRE ruling (b)), decided once at create from the
    /// ADMITTED chain itself (the admission's carried chain plan, never a bucket id parsed): each bucket the
    /// admission charges on the unit's member set, with its window kind; the unit's lane; the member (the key id)
    /// and its group at create (whoever opened the run pays); the metering provider (the lane's plane, as the
    /// metering row of a plane lane with no served provider names it). In memory only. `None`: the unit charges
    /// no money, its admission carried no chain, or a name is past its bound.
    pub fn run_payer(&self) -> Option<crate::governance::batch::run_tail::RunBinding> {
        if !self.charges {
            return None;
        }
        let money = &self.money;
        let key = &money.key;
        let chain = money.cost.admitted_chain(key, money.charge.chain()?)?;
        let (set_plane, set) = busbar_kernel_ledger::cost::split_plane_lane(&money.member_set);
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per run created, bounded by the key's configured budget chain"
            )
        )]
        let (buckets, periods): (Vec<String>, Vec<String>) = chain
            .iter()
            .filter(|bucket| bucket.applies_to(set_plane, set))
            .map(|bucket| (bucket.bucket_id.to_owned(), bucket.window.to_owned()))
            .unzip();
        let lane = money.lane.as_str();
        let (provider, _) = busbar_kernel_ledger::cost::split_plane_lane(lane);
        crate::governance::batch::run_tail::RunBinding::new(buckets, lane, &key.id)
            .and_then(|binding| {
                binding.billed(key.group.as_deref().unwrap_or(""), provider, periods)
            })
            .ok()
    }
    pub(crate) fn matches_governance(&self, governance: &GovState) -> bool {
        std::ptr::eq(self.governance.as_ref(), governance)
    }
    pub fn is_live(&self) -> bool {
        self.context.is_live() && self.context.effects_allowed()
    }
    pub fn accepts_walk(&self, walk: &RequestWalk) -> bool {
        self.is_live()
            && self.walk.as_ref().is_some_and(|(held, _)| {
                Arc::ptr_eq(&held.identity, &walk.identity) && walk.accepts(&self.context)
            })
    }
    pub fn walk_key(&self) -> Option<&str> {
        self.walk.as_ref().map(|(_, key)| key.as_str())
    }
    /// The member set name a budget downgrade moved the walk to (`on_exhaust: downgrade`), if one did.
    pub fn downgraded(&self) -> Option<&str> {
        self.asked.as_ref().map(|_| self.domain.name())
    }
    /// The walk the request named: the one it asked for when a budget downgrade moved it off it.
    pub fn requested(&self) -> Option<&str> {
        self.asked
            .as_ref()
            .map(|(_, key)| key.as_str())
            .or_else(|| self.walk_key())
    }
    /// A later FORWARD may only reuse the same frozen route; Local never acquires a route later.
    /// A unit a budget downgrade moved also accepts the route its FORWARD asked for: the plane
    /// names the same member again, and the unit stays on the walk it was admitted on.
    pub fn accepts_route(&self, routes: &RequestRoutes, selector: Option<&str>) -> bool {
        self.is_live()
            && Arc::ptr_eq(&self.routes, &routes.identity)
            && routes.resolve(selector).is_ok_and(|(domain, walk)| {
                (domain == self.domain
                    && (self.walk_key() == Some(walk.as_str())
                        // XC-F10: a pinned member admitted over its failover member set.
                        || self.walk_key().is_some_and(|key| {
                            selector.and_then(|name| routes.member_set_holding(name)) == Some(key)
                        })))
                    || self
                        .asked
                        .as_ref()
                        .is_some_and(|(asked, key)| *asked == domain && *key == walk)
            })
    }
    #[cfg(test)]
    pub(in crate::plane_driver) fn matches_money(
        &self,
        book: &Arc<()>,
        open: &Arc<()>,
        grant: &Arc<AdmitGrant>,
    ) -> bool {
        self.is_live() && self.matches_money_identity(book, open, grant)
    }
    /// Terminal cleanup only: retirement closes effects but does not erase the original Open.
    pub(in crate::plane_driver) fn matches_money_identity(
        &self,
        book: &Arc<()>,
        open: &Arc<()>,
        grant: &Arc<AdmitGrant>,
    ) -> bool {
        Arc::ptr_eq(&self.book, book)
            && Arc::ptr_eq(&self.open, open)
            && Arc::ptr_eq(&self.grant, grant)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/request_admission_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/request_credential_tests.rs"]
mod credential_tests;
#[cfg(test)]
#[path = "tests/request_registration_support.rs"]
mod registration_support;
#[cfg(test)]
pub(crate) use registration_support::CommandAdmissionFixture;
