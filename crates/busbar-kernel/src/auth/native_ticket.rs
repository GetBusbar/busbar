// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The ticket verifier of the native path: step 2 of a route whose admission is
//! [`Admission::Ticket`] (`VerifyBy::TicketOrChain`), and the issued-credential step of the
//! holder chain on a `CALLER_HOLDER` data route ([`NativeTicketVerifier::verify_issued`]).
//!
//! A ticket is core's own credential, issued (`I_ISSUE_FOR_RESOURCE`) for a principal that was
//! verified and judged on the issuance route, good only for the resource it names. Core's ticket
//! store ([`crate::plane_grants::Tickets`]) seals what a ticket is for: the plane image, the
//! plane instance's configured name, the audience (the door it opens), its subject, its expiry
//! and its single use. That is not yet who may spend it: a subject is a name, and money, limits
//! and scope are judged against a key. This module binds the two halves.
//!
//! * At the mint ([`IssuerBound::mint`]) the issuer's governed key, the door and the expiry are
//!   written into the row core keeps for the ticket, around the plane's own record. The mint is
//!   refused when no verified principal of that subject is being served on the minting instance
//!   (issuance is an authenticated act), the ticket is always single-use, and its life is held
//!   under [`TICKET_LIFE_MAX_S`] and the issuer key's own expiry.
//! * At the door ([`IssuerBound::redeem`]) the seal is opened and the row taken (one request on
//!   any replica wins), the door and expiry are checked again from the row, and the issuer is
//!   asked for as it stands NOW. The key the request runs under is the standing one, never the
//!   one the row remembers: a ticket admits what its issuer can do at the moment it is spent,
//!   and nothing once the issuer is disabled, deleted, expired, rotated or unbound.
//!
//! [`NativeTicketVerifier::verify`] is what the listener calls. Its answer is the fact the
//! admission table reads ([`Verified::Ticket`], [`Verified::Denied`], [`Verified::Unavailable`]):
//! every refusal of a presented ticket is the one 401, the reason goes to the log, and a ticket
//! store that cannot answer is the 503. A presented ticket that is refused never falls through to
//! the route's chain.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use foldhash::HashMap;

use busbar_contract::records::VirtualKey;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_ports::auth::Identity;

use super::admission_table::{Admission, Facts, Verified, VerifyBy};
use super::route_record::{RouteClass, RouteRecord, Scope, Who};
use crate::governance::{TicketRefusal as MintRefusal, DELEGATED_MINTS_NO_TICKET};
use crate::host_services::Standing;
use crate::plane_driver::port_intents::Namespace;
use crate::plane_grants::{TicketAdmitted, TicketDenied, TicketMint, Tickets};
use crate::plugin_records::RecordsDenied;

/// The longest a native ticket lives, seconds. A mint that asks for more is given this much (the
/// expiry core answers is the one the plane tells its client).
pub const TICKET_LIFE_MAX_S: u64 = 600;

/// The default of `auth.one_time_tokens.max_unused_per_key`: the most unredeemed tickets one issuer
/// key holds on one node. The 1.6 ticket custody's per-key bound (`TICKET_CUSTODY_PER_KEY`,
/// ed9b07727e), whose test refused the 257th.
pub const TICKETS_PER_KEY_MAX: usize = 256;

/// The default of `auth.one_time_tokens.max_unused_per_node`: the most unredeemed tickets one node
/// holds across every key. The 1.6 ticket custody's node bound (`TICKET_CUSTODY_CAP`,
/// ed9b07727e). Sixteen saturated keys fill a node.
pub const TICKETS_PER_NODE_MAX: usize = 4_096;

/// The operator's bounds on unused one-time tokens (`auth.one_time_tokens`): always applied, defaults
/// [`TICKETS_PER_KEY_MAX`] and [`TICKETS_PER_NODE_MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TicketCaps {
    /// `auth.one_time_tokens.max_unused_per_key`.
    pub per_key: usize,
    /// `auth.one_time_tokens.max_unused_per_node`.
    pub per_node: usize,
}

impl TicketCaps {
    /// The defaults.
    pub const DEFAULT: Self = Self {
        per_key: TICKETS_PER_KEY_MAX,
        per_node: TICKETS_PER_NODE_MAX,
    };

    /// The config loader's check: each bound at least one, and a key's bound within the node's.
    pub fn checked(self) -> Result<Self, &'static str> {
        if self.per_key == 0 {
            return Err("auth.one_time_tokens.max_unused_per_key must be at least 1");
        }
        if self.per_node == 0 {
            return Err("auth.one_time_tokens.max_unused_per_node must be at least 1");
        }
        if self.per_key > self.per_node {
            return Err(
                "auth.one_time_tokens.max_unused_per_key must not exceed auth.one_time_tokens.max_unused_per_node",
            );
        }
        Ok(self)
    }
}

impl Default for TicketCaps {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The door of a native ticket route: the audience every credential core issues for a resource
/// (`I_ISSUE_FOR_RESOURCE`) is minted for, and the audience every ticket route's desk redeems
/// under. One text for both sides: a ticket minted for any other audience opens no ticket route.
pub const TICKET_DOOR: &str = "ticket";

/// The largest record a plane may store with a ticket (`IR_RECORD`, at most 64 KiB), less the
/// room the issuer binding takes in the same row.
pub(crate) const PLANE_RECORD_MAX: usize = 65_536 - BINDING_ROOM;

/// The room kept for the issuer binding in a ticket's row.
pub(crate) const BINDING_ROOM: usize = 16_384;

/// The mark of a row that carries an issuer binding, and its layout version.
pub(crate) const BINDING_MARK: &[u8; 4] = b"bbi1";

/// Whether this module is the verifier of `by`: the table selects it for exactly one way of
/// verifying. Written with no catch-all arm, so a new way of verifying must say here whether a
/// ticket has any part in it. (On a holder data route, `VerifyBy::Chain`, an issued credential
/// is a step of the chain itself, [`NativeTicketVerifier::verify_issued`], not this selection.)
pub const fn selected_by(by: VerifyBy) -> bool {
    match by {
        VerifyBy::TicketOrChain => true,
        VerifyBy::Nobody
        | VerifyBy::Chain
        | VerifyBy::ChainIfPresented
        | VerifyBy::Signature
        | VerifyBy::AdminChain => false,
    }
}

/// Whether a route takes a credential core issued as a step of its holder chain
/// ([`NativeTicketVerifier::verify_issued`]): a data route whose callers are verified principals
/// (`CALLER_HOLDER`). A route that also has the ticket bit is a ticket route
/// ([`NativeTicketVerifier::verify`]) and is not judged twice.
pub fn holds_issued(record: &RouteRecord) -> bool {
    record.class == RouteClass::Data
        && record.who.has(Who::PRINCIPAL)
        && !record.who.has(Who::TICKET)
}

/// The resource an admitted credential was issued for: the `scope` its store sealed at the issue
/// (`TicketMint.scope` = the `I_ISSUE_FOR_RESOURCE` resource), as its identity carries it.
fn issued_resource(identity: &Identity) -> Option<&str> {
    identity
        .claims()
        .find(|(name, _)| *name == "scope")
        .and_then(|(_, value)| std::str::from_utf8(value).ok())
}

/// Whether a credential issued for `resource` (`<kind>:<value>`) names a resource of a route
/// whose scope is `scope`: its kind is the route's walk kind or one of its selected kinds; on a
/// route of scope none, the plane's root term (`root_term`, its `D_ROOT_TERM`; a plane that
/// states none takes no issued credential there). The value is the plane's to judge on a
/// scope-none route (it reads its own record) and the member's on a walk route
/// ([`issued_walk_member`]), and the selection's on a selected kind ([`issued_selection_admits`]).
/// Kinds compare as opaque text.
pub fn issued_for_route(resource: &str, scope: &Scope, root_term: Option<&str>) -> bool {
    let Some((kind, value)) = resource.split_once(':') else {
        return false;
    };
    if kind.is_empty() || value.is_empty() {
        return false;
    }
    if scope.walk.is_none() && scope.selected.is_empty() {
        return root_term == Some(kind);
    }
    scope.walk.as_deref() == Some(kind) || scope.selected.iter().any(|named| &**named == kind)
}

/// The member a request admitted by a credential issued for `resource` (`<kind>:<value>`) must
/// walk on a route whose scope is `scope`: the value, where the kind is the route's walk kind, or,
/// on a scope-none route, the plane's root term `root_term` (the one kind such a route admits an
/// issued credential of, [`issued_for_route`]: a plane's session ticket on its offer door).
/// The session refuses a FORWARD whose walk names any other member, or none, before any upstream
/// byte (`plane_driver::port_serve::issued_walk`): a credential issued for member A of a kind
/// never serves member B of that kind. `None`: the credential binds no member of the walk (a
/// selected kind, whose value binds the selection, [`issued_selection_admits`]). A scope-none route
/// that answers its caller first admits its walk with the request (MEDIA-ANSWER-FIRST), before the
/// plane can name a member: the ticket's member is that walk, and the FORWARD the plane states
/// after its answer must name it. Kinds and values compare as opaque text.
pub fn issued_walk_member<'a>(
    resource: &'a str,
    scope: &Scope,
    root_term: Option<&str>,
) -> Option<&'a str> {
    let (kind, value) = resource.split_once(':')?;
    let walk_kind = if scope.is_none() {
        root_term
    } else {
        scope.walk.as_deref()
    };
    (!kind.is_empty() && !value.is_empty() && walk_kind == Some(kind)).then_some(value)
}

/// Whether the resources a plane selected for a request admitted by a credential issued for
/// `resource` (`<kind>:<value>`) stay within it, on a route whose scope is `scope`: where the kind
/// is one of the route's selected kinds, the selection names exactly that value of that kind (the
/// value, and no other value of the kind; a selection that names none of the kind is refused, as
/// it is not the resource the credential was issued for). The data admission refuses any other
/// selection with the one 401 before the plane's request and before any upstream byte
/// (`auth::native_data::PendingData::select`): a credential issued for value A of a selected kind
/// never serves value B of that kind. A kind the route does not select (its walk kind, whose
/// member the session binds, [`issued_walk_member`]; a scope-none route's root term) binds no
/// selection: `true`. Kinds and values compare as opaque text; other kinds in the selection are
/// not the credential's to judge.
pub fn issued_selection_admits<'s>(
    resource: &str,
    scope: &Scope,
    selected: impl IntoIterator<Item = (&'s str, &'s str)>,
) -> bool {
    let Some((kind, value)) = resource.split_once(':') else {
        return false;
    };
    if kind.is_empty() || value.is_empty() {
        return false;
    }
    if !scope.selected.iter().any(|named| &**named == kind) {
        return true;
    }
    let mut named = false;
    for (selected_kind, selected_value) in selected {
        if selected_kind != kind {
            continue;
        }
        if selected_value != value {
            return false;
        }
        named = true;
    }
    named
}

/// The verified principals being served on each plane instance: who a mint made now is for.
///
/// The listener enters the request's subject and governed key when a principal's request has
/// passed key policy on a seat, and holds the guard for the life of that request's serve. A mint
/// names only its subject; the key it binds is the one entered here. Two requests that state the
/// same subject under different keys (two providers naming one subject) make that subject's mint
/// ambiguous, and an ambiguous mint is refused.
///
/// It is also the node's book of unredeemed tickets: every mint holds a slot under its issuer key
/// until the ticket is redeemed or expires, within the operator's [`TicketCaps`].
#[derive(Default)]
pub struct Issuers {
    held: Mutex<HashMap<(u64, Box<str>), Held>>,
    unredeemed: Mutex<Unredeemed>,
}

/// The unredeemed tickets minted on this node: each issuer key's count by expiry, and the total,
/// under the bounds they are held to.
#[derive(Default)]
pub(crate) struct Unredeemed {
    pub(crate) by_key: HashMap<Box<str>, BTreeMap<u64, usize>>,
    pub(crate) total: usize,
    caps: TicketCaps,
}

impl Unredeemed {
    /// Let go of every ticket of `key` that has expired at `now_s`.
    fn prune_key(&mut self, key: &str, now_s: u64) {
        let Some(held) = self.by_key.get_mut(key) else {
            return;
        };
        let live = held.split_off(&now_s.saturating_add(1));
        let expired: usize = std::mem::replace(held, live).values().sum();
        self.total -= expired;
        if held.is_empty() {
            self.by_key.remove(key);
        }
    }

    /// Hold one more ticket of `key` expiring at `expires_at`, or say why the node holds no more.
    fn hold(&mut self, key: &str, expires_at: u64, now_s: u64) -> Result<(), MintRefusal> {
        self.prune_key(key, now_s);
        if let Some(held) = self.by_key.get(key) {
            if held.values().sum::<usize>() >= self.caps.per_key {
                let earliest = held.keys().next().copied().unwrap_or(now_s);
                return Err(MintRefusal::KeySaturated {
                    retry_after_secs: retry_after(earliest, now_s),
                });
            }
        }
        if self.total >= self.caps.per_node {
            // The full node's sweep, out of line: it runs only when the node's book is full.
            self.prune_all(now_s);
            if self.total >= self.caps.per_node {
                let earliest = self.earliest_expiry(now_s);
                return Err(MintRefusal::NodeSaturated {
                    retry_after_secs: retry_after(earliest, now_s),
                });
            }
        }
        match self.by_key.get_mut(key) {
            Some(held) => {
                *held.entry(expires_at).or_insert(0) += 1;
                self.total += 1;
            }
            // The key's first unredeemed ticket: its name is keyed once, out of line.
            None => self.first_hold(key, expires_at),
        }
        Ok(())
    }

    /// One ticket of `key` expiring at `expires_at` is no longer unredeemed.
    fn release(&mut self, key: &str, expires_at: u64) {
        let Some(held) = self.by_key.get_mut(key) else {
            return;
        };
        let Some(count) = held.get_mut(&expires_at) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            held.remove(&expires_at);
        }
        self.total -= 1;
        if held.is_empty() {
            self.by_key.remove(key);
        }
    }
}

/// The seconds until the slot expiring at `earliest` frees, at least one.
fn retry_after(earliest: u64, now_s: u64) -> u32 {
    u32::try_from(earliest.saturating_sub(now_s))
        .unwrap_or(u32::MAX)
        .max(1)
}

/// One ticket's slot in the node's book, held while its mint is in flight: given back when the mint
/// fails or is dropped, kept once the ticket is minted.
struct Slot<'a> {
    issuers: &'a Issuers,
    key: &'a str,
    expires_at: u64,
    kept: bool,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if !self.kept {
            self.issuers.release(self.key, self.expires_at);
        }
    }
}

struct Held {
    key: Arc<VirtualKey>,
    count: usize,
    ambiguous: bool,
    /// A request of this subject was admitted on a delegated `bbd_` token. Its key id names the
    /// root, so a ticket bound to it would redeem as the root's row: while it is served, a mint
    /// for the subject is refused ([`DELEGATED_MINTS_NO_TICKET`]). It lasts, as the ambiguity
    /// does, until every request of the subject has ended.
    delegated: bool,
}

/// A served principal's seat (plane instance, subject) as the `held` map is asked for it: the
/// owned key the map holds and a lent `(instance, &str)` hash and compare alike, so a lookup
/// never boxes the subject.
trait SeatKey {
    fn seat(&self) -> (u64, &str);
}

impl SeatKey for (u64, Box<str>) {
    fn seat(&self) -> (u64, &str) {
        (self.0, &self.1)
    }
}

impl SeatKey for (u64, &str) {
    fn seat(&self) -> (u64, &str) {
        (self.0, self.1)
    }
}

impl<'a> std::borrow::Borrow<dyn SeatKey + 'a> for (u64, Box<str>) {
    fn borrow(&self) -> &(dyn SeatKey + 'a) {
        self
    }
}

impl PartialEq for dyn SeatKey + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.seat() == other.seat()
    }
}

impl Eq for dyn SeatKey + '_ {}

/// The same hash as the owned `(u64, Box<str>)` key: the instance, then the subject as a `str`.
impl std::hash::Hash for dyn SeatKey + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&self.seat(), state);
    }
}

/// Whom a mint for a served subject would be bound to.
enum Issuer {
    /// The governed key the subject is served as.
    Key(Arc<VirtualKey>),
    /// A request of the subject admitted on a delegated token is being served: no mint.
    Delegated,
}

fn same_key(a: &VirtualKey, b: &VirtualKey) -> bool {
    a.id == b.id && a.generation_hash == b.generation_hash
}

impl Issuers {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// A book whose unredeemed tickets are held to `caps` (`auth.one_time_tokens`, checked at load).
    pub fn with_caps(caps: TicketCaps) -> Arc<Self> {
        let book = Self::default();
        book.unredeemed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .caps = caps;
        Arc::new(book)
    }

    /// `subject`, verified and judged as `key`, is being served on plane instance `instance`.
    pub fn enter(self: &Arc<Self>, instance: u64, subject: &str, key: &Arc<VirtualKey>) -> Serving {
        self.seat(instance, subject, key, false)
    }

    /// `subject`, admitted on a delegated `bbd_` token and judged as its effective `key`, is being
    /// served on plane instance `instance`: no mint for that subject is made while it is.
    pub fn enter_delegate(
        self: &Arc<Self>,
        instance: u64,
        subject: &str,
        key: &Arc<VirtualKey>,
    ) -> Serving {
        self.seat(instance, subject, key, true)
    }

    fn seat(
        self: &Arc<Self>,
        instance: u64,
        subject: &str,
        key: &Arc<VirtualKey>,
        delegated: bool,
    ) -> Serving {
        let at = (instance, Box::<str>::from(subject));
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.entry(at.clone())
            .and_modify(|entry| {
                entry.count += 1;
                entry.delegated |= delegated;
                if !same_key(&entry.key, key) {
                    entry.ambiguous = true;
                }
            })
            .or_insert_with(|| Held {
                key: Arc::clone(key),
                count: 1,
                ambiguous: false,
                delegated,
            });
        Serving {
            book: Arc::clone(self),
            at,
        }
    }

    /// The key a mint for `subject` on `instance` is bound to; `None` when no such principal is
    /// being served there, or two are under different keys; [`Issuer::Delegated`] while a request
    /// of that subject admitted on a delegated token is.
    fn issuer(&self, instance: u64, subject: &str) -> Option<Issuer> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        // The lookup key is lent: the subject is never boxed to ask.
        held.get(&(instance, subject) as &dyn SeatKey)
            .filter(|entry| !entry.ambiguous)
            .map(|entry| {
                if entry.delegated {
                    Issuer::Delegated
                } else {
                    Issuer::Key(Arc::clone(&entry.key))
                }
            })
    }

    /// Hold a slot for one ticket of `key` expiring at `expires_at`, before anything is written.
    fn hold<'a>(
        &'a self,
        key: &'a str,
        expires_at: u64,
        now_s: u64,
    ) -> Result<Slot<'a>, MintRefusal> {
        self.unredeemed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .hold(key, expires_at, now_s)?;
        Ok(Slot {
            issuers: self,
            key,
            expires_at,
            kept: false,
        })
    }

    /// A ticket of `key` expiring at `expires_at` was redeemed, or its mint did not complete.
    fn release(&self, key: &str, expires_at: u64) {
        self.unredeemed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(key, expires_at);
    }
}

/// One principal's request being served: while it lives, a mint for its subject on its plane
/// instance is bound to its key.
pub struct Serving {
    book: Arc<Issuers>,
    at: (u64, Box<str>),
}

impl Drop for Serving {
    fn drop(&mut self) {
        let mut held = self
            .book
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = held.get_mut(&self.at) {
            entry.count -= 1;
            // The ambiguity lasts until every request of that subject has ended: which key a
            // mint made in between would have bound cannot be said.
            if entry.count == 0 {
                held.remove(&self.at);
            }
        }
    }
}

/// What a ticket's row says of its issue, beside the plane's own record.
pub(crate) struct Binding<'a> {
    /// The issuer's governed key, as it was judged when the ticket was minted.
    pub(crate) key: VirtualKey,
    /// The audience the ticket was minted for: the door it opens. Lent by the mint, or by the row
    /// it was read from.
    pub(crate) door: &'a str,
    pub(crate) expires_at: u64,
}

impl<'r> Binding<'r> {
    /// The binding of `row` and the plane's record after it; `None` for a row no bound mint wrote.
    fn open(row: &'r [u8]) -> Option<(Self, &'r [u8])> {
        let rest = row.strip_prefix(BINDING_MARK.as_slice())?;
        let (expires_at, rest) = rest.split_at_checked(8)?;
        let expires_at = u64::from_be_bytes(expires_at.try_into().ok()?);
        let (len, rest) = rest.split_at_checked(2)?;
        let (door, rest) =
            rest.split_at_checked(usize::from(u16::from_be_bytes([len[0], len[1]])))?;
        let door = std::str::from_utf8(door).ok()?;
        let (len, rest) = rest.split_at_checked(4)?;
        let len = usize::try_from(u32::from_be_bytes(len.try_into().ok()?)).ok()?;
        let (key, plane_record) = rest.split_at_checked(len)?;
        let key: VirtualKey = busbar_contract::json::parse(key).ok()?;
        Some((
            Self {
                key,
                door,
                expires_at,
            },
            plane_record,
        ))
    }
}

/// Whether `key` may act at `now`: enabled, not deleted, not past its stored expiry.
fn stands(key: &VirtualKey, now_s: u64) -> bool {
    key.enabled && key.deleted_at.is_none() && key.expires_at.is_none_or(|until| now_s < until)
}

/// A redeemed ticket: who it admits, as what, and the record its plane stored with it.
pub struct Redeemed {
    /// The ticket's subject and scope: what the plane is given in place of the credential.
    pub identity: Identity,
    /// The plane's own record, handed to exactly this request; `None` when it stored none.
    pub record: Option<SecureVec>,
    /// The issuer's governed key as it stands now: what money, limits and scope are judged on.
    pub key: Arc<VirtualKey>,
}

/// Core's ticket store with the issuer bound into every ticket it mints. It is a [`Tickets`], so
/// it stands wherever the plain store stood: a plane's `I_ISSUE_FOR_RESOURCE` goes through
/// [`IssuerBound::mint`] and no door can redeem a ticket around the issuer check.
pub struct IssuerBound<T: ?Sized> {
    issuers: Arc<Issuers>,
    standing: Standing,
    clock: fn() -> u64,
    /// Last, so a bound store of any kind is one [`TicketDoor`].
    inner: T,
}

/// The door of bound tickets: what [`NativeTicketVerifier`] redeems through. One type, whatever
/// store is bound inside: a bound store of any kind coerces to it.
pub type TicketDoor = IssuerBound<dyn Tickets>;

impl<T: Tickets> IssuerBound<T> {
    /// `inner`: the sealed store. `issuers`: the principals being served. `standing`: a key as
    /// it stands now, or `None` when it no longer does. `clock`: UNIX seconds, the store's own.
    pub fn new(inner: T, issuers: Arc<Issuers>, standing: Standing, clock: fn() -> u64) -> Self {
        Self {
            inner,
            issuers,
            standing,
            clock,
        }
    }
}

impl<T: Tickets + ?Sized> IssuerBound<T> {
    /// Redeem `credential` at `door`: the seal, the row, the door and expiry, then the issuer as
    /// it stands now.
    pub async fn redeem(
        &self,
        plane: &Caller<'_>,
        door: &str,
        credential: &str,
        now_s: u64,
    ) -> Result<Redeemed, TicketDenied> {
        // The seal, the plane image and instance, the audience, the expiry and the single take
        // of the row are the store's. A ticket that fails any of them never reaches the issuer.
        let TicketAdmitted { identity, record } =
            self.inner.admit(plane, door, credential, now_s).await?;
        let Some(row) = record else {
            // A ticket with no row was minted around the binding: it names nobody who may spend
            // it. Never admitted on a subject alone.
            tracing::warn!(
                plane = plane.name,
                "ticket refused: it carries no issuer binding"
            );
            return Err(TicketDenied::Invalid);
        };
        let Some((binding, plane_record)) = Binding::open(&row[..]) else {
            tracing::warn!(
                plane = plane.name,
                "ticket refused: its issuer binding does not read"
            );
            return Err(TicketDenied::Invalid);
        };
        // The row is taken: whatever is decided below, the ticket is no longer unredeemed.
        self.issuers.release(&binding.key.id, binding.expires_at);
        if binding.door != door {
            tracing::info!(
                plane = plane.name,
                "ticket refused: minted for another door"
            );
            return Err(TicketDenied::Invalid);
        }
        if now_s >= binding.expires_at {
            return Err(TicketDenied::Expired);
        }
        let issued = Arc::new(binding.key);
        // The issuer as it stands now. The row's key is only the question; the answer is what
        // the request runs under, so a ticket can never carry more than its issuer has today.
        let Some(current) = (self.standing)(&issued, now_s) else {
            tracing::info!(
                plane = plane.name,
                key = %issued.id,
                "ticket refused: its issuer no longer stands"
            );
            return Err(TicketDenied::Invalid);
        };
        if !same_key(&current, &issued) || !stands(&current, now_s) {
            tracing::info!(
                plane = plane.name,
                key = %issued.id,
                "ticket refused: its issuer was rotated, disabled, deleted or has expired"
            );
            return Err(TicketDenied::Invalid);
        }
        Ok(Redeemed {
            identity,
            record: (!plane_record.is_empty()).then(|| SecureVec::from(plane_record)),
            key: current,
        })
    }
}

impl<T: Tickets + ?Sized> Tickets for IssuerBound<T> {
    fn mint<'a>(
        &'a self,
        who: &'a Caller<'_>,
        m: TicketMint<'a>,
    ) -> BoxFut<'a, Result<(Box<str>, u64), RecordsDenied>> {
        Box::pin(async move {
            let now_s = (self.clock)();
            let key = match self.issuers.issuer(who.instance, m.subject) {
                Some(Issuer::Key(key)) => key,
                Some(Issuer::Delegated) => {
                    tracing::info!(plane = who.name, "{DELEGATED_MINTS_NO_TICKET}");
                    return Err(RecordsDenied::Invalid);
                }
                None => {
                    tracing::warn!(
                        plane = who.name,
                        "ticket not minted: no verified principal of its subject is being served \
                         on this plane instance, or two are under different keys"
                    );
                    return Err(RecordsDenied::Invalid);
                }
            };
            if !stands(&key, now_s) {
                tracing::info!(plane = who.name, key = %key.id, "ticket not minted: its issuer does not stand");
                return Err(RecordsDenied::Invalid);
            }
            // The life asked for, under the ceiling and under the issuer key's own expiry.
            let mut ttl_s = m.ttl_s.min(TICKET_LIFE_MAX_S);
            if let Some(until) = key.expires_at {
                ttl_s = ttl_s.min(until.saturating_sub(now_s));
            }
            if ttl_s == 0 {
                return Err(RecordsDenied::Invalid);
            }
            if m.record.len() > PLANE_RECORD_MAX {
                return Err(RecordsDenied::TooLarge);
            }
            let binding = Binding {
                key: (*key).clone(),
                door: m.audience,
                expires_at: now_s.saturating_add(ttl_s),
            };
            let row = SecureVec::from(binding.seal(m.record).ok_or(RecordsDenied::TooLarge)?);
            // The issuer key's unredeemed tickets are bounded on this node, and so are the
            // node's: a saturated mint is refused before any row is written.
            let mut slot = match self.issuers.hold(&key.id, binding.expires_at, now_s) {
                Ok(slot) => slot,
                Err(refusal) => {
                    tracing::info!(
                        plane = who.name,
                        key = %key.id,
                        retry_after_s = refusal.retry_after_secs(),
                        "{}",
                        refusal.reason()
                    );
                    return Err(RecordsDenied::Quota);
                }
            };
            let minted = self
                .inner
                .mint(
                    who,
                    TicketMint {
                        ttl_s,
                        // Single use, whatever the plane asked: one ticket admits one request.
                        once: true,
                        record: &row[..],
                        // Every field named: nothing of the mint passes unread.
                        subject: m.subject,
                        scope: m.scope,
                        audience: m.audience,
                        prefix: m.prefix,
                    },
                )
                .await?;
            // The ticket is unredeemed until its redemption or its expiry gives the slot back.
            slot.kept = true;
            // The issuance is recorded with who it is for and how long it lives, never its text.
            tracing::info!(
                plane = who.name,
                key = %key.id,
                expires_at = minted.1,
                "ticket minted"
            );
            Ok(minted)
        })
    }

    fn is_ticket(&self, credential: &str) -> bool {
        self.inner.is_ticket(credential)
    }

    /// The plane driver's own door ([`crate::plane_driver::port_serve::TicketGate`]) redeems
    /// through the same checks; it is handed the plane's record and never the row.
    fn admit<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        audience: &'a str,
        credential: &'a str,
        now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        Box::pin(async move {
            let redeemed = self.redeem(plane, audience, credential, now_s).await?;
            Ok(TicketAdmitted {
                identity: redeemed.identity,
                record: redeemed.record,
            })
        })
    }
}

/// What a request's head presents to a ticket route.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Presented<'a> {
    /// No `Authorization: Bearer` credential that is a ticket: the route's chain judges the
    /// request, where its record admits a principal.
    NoTicket,
    /// One ticket, and no other `authorization` line beside it.
    Ticket(&'a str),
    /// A ticket beside another `authorization` line: which one the caller means cannot be said,
    /// and a ticket is never spent on a guess.
    Ambiguous,
}

/// The credential never prints.
impl std::fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoTicket => "NoTicket",
            Self::Ticket(_) => "Ticket(..)",
            Self::Ambiguous => "Ambiguous",
        })
    }
}

/// What `headers` present to `door`. Every `authorization` line is read, not the first.
pub fn presented<'a>(
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    door: &TicketDoor,
) -> Presented<'a> {
    let mut lines = 0usize;
    let mut ticket = None;
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("authorization") {
            continue;
        }
        lines += 1;
        let Ok(value) = std::str::from_utf8(value) else {
            continue;
        };
        let Some((scheme, credential)) = value.split_once(' ') else {
            continue;
        };
        let credential = credential.trim();
        if scheme.eq_ignore_ascii_case("bearer") && door.is_ticket(credential) {
            if ticket.is_some() {
                return Presented::Ambiguous;
            }
            ticket = Some(credential);
        }
    }
    match ticket {
        None => Presented::NoTicket,
        Some(credential) if lines == 1 => Presented::Ticket(credential),
        Some(_) => Presented::Ambiguous,
    }
}

/// Why a presented ticket was not admitted. The caller is told none of it: every reason but
/// [`TicketRefused::Unavailable`] is the one 401, and that one is the 503.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketRefused {
    /// The route's record admits no ticket.
    RouteTakesNoTicket,
    /// A ticket beside another credential.
    Ambiguous,
    /// The seal does not open; another plane, instance or door; no issuer binding; the issuer no
    /// longer stands.
    Invalid,
    Expired,
    /// The ticket already admitted a request, on this replica or another.
    Replayed,
    /// The ticket store could not be reached. Not a denial.
    Unavailable,
}

impl TicketRefused {
    /// The reason, for the log. It names no credential and no key.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::RouteTakesNoTicket => "the route admits no ticket",
            Self::Ambiguous => "a ticket was presented beside another credential",
            Self::Invalid => "the ticket is not one this door admits",
            Self::Expired => "the ticket has expired",
            Self::Replayed => "the ticket was already used",
            Self::Unavailable => "the ticket store could not answer",
        }
    }

    /// The fact the admission table reads.
    pub const fn verified(self) -> Verified {
        match self {
            Self::Unavailable => Verified::Unavailable,
            Self::RouteTakesNoTicket
            | Self::Ambiguous
            | Self::Invalid
            | Self::Expired
            | Self::Replayed => Verified::Denied,
        }
    }

    const fn of(denied: TicketDenied) -> Self {
        match denied {
            TicketDenied::Invalid => Self::Invalid,
            TicketDenied::Expired => Self::Expired,
            TicketDenied::Replayed => Self::Replayed,
            TicketDenied::Unavailable => Self::Unavailable,
        }
    }
}

/// A request a ticket admitted. Only [`NativeTicketVerifier::verify`] makes one: the serving code
/// that opens the unit takes its key from here and from nowhere else.
pub struct TicketVerified {
    redeemed: Redeemed,
    /// The plane instance whose door admitted it.
    instance: u64,
    /// The resource (`<kind>:<value>`) the credential was issued for, where it was admitted as a
    /// step of a holder route's chain ([`NativeTicketVerifier::verify_issued`]); `None` on a
    /// ticket route, whose record admits a ticket as such.
    issued_for: Option<Box<str>>,
}

impl TicketVerified {
    /// The resource (`<kind>:<value>`, sealed at its issue) a credential admitted on a holder
    /// route was issued for; `None` for one a ticket route admitted.
    pub fn issued_for(&self) -> Option<&str> {
        self.issued_for.as_deref()
    }

    /// Whether this credential may serve the member a walk route's request names (`W_MEMBER`),
    /// once it is known: a credential issued for a resource serves that resource's member and no
    /// other. A ticket a ticket route admitted is bound to no resource here (its plane checks its
    /// record). A `false` is the one 401, as any refused credential.
    #[cfg(test)]
    fn admits_member(&self, member: &str) -> bool {
        match self.issued_for.as_deref() {
            None => true,
            Some(resource) => resource
                .split_once(':')
                .is_some_and(|(_, value)| value == member),
        }
    }

    /// The issuer's governed key as it stands now: the principal of the unit.
    pub fn key(&self) -> &Arc<VirtualKey> {
        &self.redeemed.key
    }

    /// What the plane is given in place of the credential: the ticket's subject and scope.
    pub fn identity(&self) -> &Identity {
        &self.redeemed.identity
    }

    /// `PlaneReq.ticket_record`: the record the plane stored at the mint; empty when it stored none.
    pub fn ticket_record(&self) -> &[u8] {
        self.redeemed.record.as_deref().unwrap_or_default()
    }

    /// The plane instance whose door admitted the ticket.
    pub fn instance(&self) -> u64 {
        self.instance
    }

    /// The fact the admission table reads.
    pub const fn verified(&self) -> Verified {
        Verified::Ticket
    }
}

/// The key and the record never print.
impl std::fmt::Debug for TicketVerified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TicketVerified")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

/// Step 2's answer on a ticket route.
#[derive(Debug)]
pub enum TicketJudged {
    /// No ticket is presented: the route's chain judges the request if its record admits a
    /// principal, and nobody does if it admits a ticket alone.
    NoTicket,
    Admitted(TicketVerified),
    Refused(TicketRefused),
}

impl TicketJudged {
    /// What the admission table is told of this request. `presented`: a credential carrier of the
    /// route's chain is on the head (it changes the code recorded, never the answer). With no
    /// ticket presented the verify step is left to the chain: `verified` is `None`, unless the
    /// record admits a ticket alone, where a request with none is not verified.
    pub fn facts(&self, record: &RouteRecord, presented: bool) -> Facts {
        let ticket_presented = !matches!(self, Self::NoTicket);
        let mut facts = Facts::arrived(presented, ticket_presented);
        facts.verified = match self {
            Self::Admitted(admitted) => Some(admitted.verified()),
            Self::Refused(refused) => Some(refused.verified()),
            Self::NoTicket if record.who.has(Who::PRINCIPAL) => None,
            Self::NoTicket => Some(Verified::Denied),
        };
        facts
    }
}

/// The ticket verifier of one plane instance's ticket routes.
pub struct NativeTicketVerifier {
    door: Arc<TicketDoor>,
    who: Namespace,
    /// The audience this instance's ticket routes redeem under.
    audience: Box<str>,
}

impl NativeTicketVerifier {
    /// `door`: the bound store. `who`: the plane instance (a ticket another instance minted does
    /// not open). `audience`: what a ticket must have been minted for to open these routes.
    pub fn new(door: Arc<TicketDoor>, who: Namespace, audience: &str) -> Self {
        Self {
            door,
            who,
            audience: audience.into(),
        }
    }

    /// Whether a route with this admission is this verifier's.
    pub fn serves(admission: Admission) -> bool {
        admission == Admission::Ticket
    }

    /// What the head presents to this door, before anything is spent.
    pub fn presented<'a>(
        &self,
        headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    ) -> Presented<'a> {
        presented(headers, &*self.door)
    }

    /// Judge the head of a request on a route whose record is `record`. A ticket is spent only
    /// here, only once, and only when it is the one credential on the head.
    pub async fn verify<'a>(
        &self,
        record: &RouteRecord,
        headers: impl Iterator<Item = (&'a str, &'a [u8])>,
        now_s: u64,
    ) -> TicketJudged {
        let credential = match self.presented(headers) {
            Presented::NoTicket => return TicketJudged::NoTicket,
            Presented::Ambiguous => return self.refused(TicketRefused::Ambiguous),
            Presented::Ticket(credential) => credential,
        };
        // A ticket on a route that admits none is not read as one by any other verifier either:
        // it is refused here, unspent.
        if !record.who.has(Who::TICKET) {
            return self.refused(TicketRefused::RouteTakesNoTicket);
        }
        let plane = self.who.caller();
        match self
            .door
            .redeem(&plane, &self.audience, credential, now_s)
            .await
        {
            Ok(redeemed) => TicketJudged::Admitted(TicketVerified {
                redeemed,
                instance: self.who.instance,
                issued_for: None,
            }),
            Err(denied) => self.refused(TicketRefused::of(denied)),
        }
    }

    /// The issued-credential step of the holder chain: judge the head of a request on a
    /// `CALLER_HOLDER` data route (`Who::PRINCIPAL`, no ticket bit), where core's ticket store is
    /// open for the instance. A credential core issued (`I_ISSUE_FOR_RESOURCE`) is admitted in
    /// the principal's place when it is the one credential on the head, its seal, door, expiry
    /// and issuer hold exactly as on a ticket route ([`IssuerBound::redeem`]), and the resource
    /// sealed at its issue names a resource of THIS route ([`issued_for_route`]). `root_term` is
    /// the plane's `D_ROOT_TERM`: the kind a credential for a scope-none route must name.
    ///
    /// No ticket on the head is [`TicketJudged::NoTicket`]: the route's chain judges the request
    /// as on any holder route. A credential issued for another resource is spent and refused (the
    /// one 401). On a walk route the member is not known on the head: the admitted resource rides
    /// the request's admission ([`TicketVerified::issued_for`]) and the session refuses, with the
    /// same 401, a FORWARD whose walk names any member but the one it was issued for
    /// ([`issued_walk_member`], `plane_driver::port_serve::issued_walk`).
    ///
    /// Where no store or signing key is open there is no desk, this step never runs, and the
    /// route is served by its chain alone (principal-only), never unmounted.
    pub async fn verify_issued<'a>(
        &self,
        record: &RouteRecord,
        root_term: Option<&str>,
        headers: impl Iterator<Item = (&'a str, &'a [u8])>,
        now_s: u64,
    ) -> TicketJudged {
        let credential = match self.presented(headers) {
            Presented::NoTicket => return TicketJudged::NoTicket,
            Presented::Ambiguous => return self.refused(TicketRefused::Ambiguous),
            Presented::Ticket(credential) => credential,
        };
        // Only a holder's data route takes an issued credential as a step of its chain; any other
        // refuses it here, unspent.
        if !holds_issued(record) {
            return self.refused(TicketRefused::RouteTakesNoTicket);
        }
        let plane = self.who.caller();
        let redeemed = match self
            .door
            .redeem(&plane, &self.audience, credential, now_s)
            .await
        {
            Ok(redeemed) => redeemed,
            Err(denied) => return self.refused(TicketRefused::of(denied)),
        };
        let resource = issued_resource(&redeemed.identity);
        let Some(resource) =
            resource.filter(|resource| issued_for_route(resource, &record.scope, root_term))
        else {
            tracing::info!(
                plane = &*self.who.name,
                "issued credential refused: it was issued for no resource of this route"
            );
            return self.refused(TicketRefused::Invalid);
        };
        let issued_for = Some(Box::<str>::from(resource));
        TicketJudged::Admitted(TicketVerified {
            redeemed,
            instance: self.who.instance,
            issued_for,
        })
    }

    fn refused(&self, refused: TicketRefused) -> TicketJudged {
        match refused {
            TicketRefused::Unavailable => tracing::warn!(
                plane = &*self.who.name,
                reason = refused.reason(),
                "ticket not judged"
            ),
            _ => tracing::info!(
                plane = &*self.who.name,
                reason = refused.reason(),
                "ticket refused"
            ),
        }
        TicketJudged::Refused(refused)
    }
}

/// One plane instance's ticket desk: the door its ticket routes redeem at, and the book its
/// served principals are entered in so that a mint made during their request is bound to their
/// key. Built at boot, once per plane instance, only where core's ticket store is open.
pub struct TicketDesk {
    verifier: NativeTicketVerifier,
    issuers: Arc<Issuers>,
}

impl TicketDesk {
    /// `door`: the bound store. `who`: the plane instance. `issuers`: the book the same store
    /// mints from. The audience is [`TICKET_DOOR`], and no other.
    pub fn new(door: Arc<TicketDoor>, who: Namespace, issuers: Arc<Issuers>) -> Arc<Self> {
        Arc::new(Self {
            verifier: NativeTicketVerifier::new(door, who, TICKET_DOOR),
            issuers,
        })
    }

    /// The verifier of this instance's ticket routes.
    pub fn verifier(&self) -> &NativeTicketVerifier {
        &self.verifier
    }

    /// The plane instance this desk is of: the instance an `I_ISSUE_FOR_RESOURCE` is minted as.
    pub fn instance(&self) -> u64 {
        self.verifier.who.instance
    }

    /// `subject`, verified by its route's chain and judged as `key`, is being served on this
    /// instance: until the guard drops, a mint for that subject is bound to that key.
    pub fn serving(&self, subject: &str, key: &Arc<VirtualKey>) -> Serving {
        self.issuers.enter(self.verifier.who.instance, subject, key)
    }

    /// `subject`, admitted on a delegated `bbd_` token and judged as its effective `key`, is being
    /// served on this instance: until the guard drops, no mint for that subject is made.
    pub fn serving_delegate(&self, subject: &str, key: &Arc<VirtualKey>) -> Serving {
        self.issuers
            .enter_delegate(self.verifier.who.instance, subject, key)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/native_ticket_tests.rs"]
mod tests;

/// The issued-credential step of the holder chain: a credential core issued for a resource is
/// admitted on a holder data route of that resource, and on no other route.
#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod issued_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use busbar_contract::records::ScopeRef;

    use super::*;
    use crate::auth::reference_plane;
    use crate::plane_grants::SealedTickets;
    use crate::plugin_records::StoreRecords;

    const NOW: u64 = 1_800_000_000;
    const INSTANCE: u64 = 9;

    static CLOCK: AtomicU64 = AtomicU64::new(NOW);

    fn clock() -> u64 {
        CLOCK.load(Ordering::SeqCst)
    }

    fn who() -> Namespace {
        Namespace {
            plugin: Arc::from("plane-under-test"),
            name: Arc::from("issued"),
            instance: INSTANCE,
            slot: 0,
        }
    }

    fn issuer() -> Arc<VirtualKey> {
        Arc::new(VirtualKey {
            id: "key-issuer".into(),
            generation_hash: "g1".into(),
            name: "key-issuer".into(),
            allowed_scopes: Some(vec![ScopeRef::of("pool", "small")]),
            enabled: true,
            ..Default::default()
        })
    }

    /// A holder data route (`CALLER_HOLDER`: principal, no ticket bit) of `scope`.
    fn holder_route(scope: Scope) -> RouteRecord {
        RouteRecord {
            class: RouteClass::Data,
            who: Who::PRINCIPAL,
            scope,
            ..reference_plane::route_of(Admission::Ticket)
                .expect("the reference plane has a ticket route")
                .record
        }
    }

    fn bearer(ticket: &str) -> Vec<(String, Vec<u8>)> {
        vec![(
            "authorization".to_owned(),
            format!("Bearer {ticket}").into_bytes(),
        )]
    }

    fn head(headers: &[(String, Vec<u8>)]) -> impl Iterator<Item = (&str, &[u8])> + '_ {
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
    }

    struct Rig {
        bound: Arc<IssuerBound<SealedTickets<StoreRecords>>>,
        issuers: Arc<Issuers>,
        verifier: NativeTicketVerifier,
    }

    async fn rig() -> Rig {
        CLOCK.store(NOW, Ordering::SeqCst);
        let core = crate::real_store::core().await;
        let sealed = SealedTickets::new(StoreRecords::with_clock(core, clock), &[9u8; 32], clock)
            .expect("a 32-byte key");
        let issuers = Issuers::new();
        let key = issuer();
        let standing: Standing = Arc::new(move |_: &Arc<VirtualKey>, _now: u64| Some(key.clone()));
        let bound = Arc::new(IssuerBound::new(
            sealed,
            Arc::clone(&issuers),
            standing,
            clock,
        ));
        let verifier =
            NativeTicketVerifier::new(Arc::clone(&bound) as Arc<TicketDoor>, who(), TICKET_DOOR);
        Rig {
            bound,
            issuers,
            verifier,
        }
    }

    impl Rig {
        /// An `I_ISSUE_FOR_RESOURCE` for `resource`, made while its issuer's request is served.
        async fn issue(&self, resource: &str) -> String {
            let key = issuer();
            let _serving = self.issuers.enter(INSTANCE, "alice", &key);
            let (ticket, _) = self
                .bound
                .mint(
                    &who().caller(),
                    TicketMint {
                        subject: "alice",
                        scope: resource,
                        audience: TICKET_DOOR,
                        ttl_s: 60,
                        once: true,
                        prefix: "ek_",
                        record: b"plane-record",
                    },
                )
                .await
                .expect("a served principal is issued a credential");
            ticket.into()
        }
    }

    #[test]
    fn an_issued_resource_names_a_route_by_its_kind() {
        let walk = Scope::walk("pools");
        let selected = Scope::selected(&["models"]);
        let none = Scope::none();
        assert!(issued_for_route("pools:small", &walk, None));
        assert!(issued_for_route("models:m1", &selected, None));
        assert!(!issued_for_route("streams:s1", &walk, Some("streams")));
        assert!(!issued_for_route("pools:small", &selected, None));
        // Scope none: the plane's root term, and nothing where the plane states none.
        assert!(issued_for_route("streams:s1", &none, Some("streams")));
        assert!(!issued_for_route("pools:small", &none, Some("streams")));
        assert!(!issued_for_route("streams:s1", &none, None));
        // Not a resource at all.
        for malformed in ["", "pools", "pools:", ":small", "realtime"] {
            assert!(!issued_for_route(malformed, &walk, None), "{malformed:?}");
        }
    }

    #[test]
    fn an_issued_resource_of_the_walk_kind_binds_the_walk_to_its_member() {
        let walk = Scope::walk("pools");
        let both = Scope::walk_and_selected("pools", &["models"]);
        let none = Scope::none();
        assert_eq!(
            issued_walk_member("pools:small", &walk, None),
            Some("small")
        );
        assert_eq!(
            issued_walk_member("pools:small", &both, Some("pools")),
            Some("small")
        );
        // A selected kind binds no member of the walk.
        assert_eq!(issued_walk_member("models:m1", &both, Some("models")), None);
        // A scope-none route binds its plane's root term to its member (the SDP door's ticket),
        // and no other kind; with no root term it binds nothing.
        assert_eq!(
            issued_walk_member("streams:s1", &none, Some("streams")),
            Some("s1")
        );
        assert_eq!(issued_walk_member("pools:s1", &none, Some("streams")), None);
        assert_eq!(issued_walk_member("streams:s1", &none, None), None);
        // A walk route's kind is its own, never the root term.
        assert_eq!(
            issued_walk_member("streams:s1", &walk, Some("streams")),
            None
        );
        for malformed in ["", "pools", "pools:", ":small"] {
            assert_eq!(
                issued_walk_member(malformed, &walk, None),
                None,
                "{malformed:?}"
            );
            assert_eq!(
                issued_walk_member(malformed, &none, Some("pools")),
                None,
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn an_issued_resource_of_a_selected_kind_binds_the_selection_to_its_value() {
        let selected = Scope::selected(&["models"]);
        let both = Scope::walk_and_selected("pools", &["models"]);
        assert!(issued_selection_admits(
            "models:m1",
            &selected,
            [("models", "m1")]
        ));
        assert!(issued_selection_admits(
            "models:m1",
            &both,
            [("models", "m1")]
        ));
        // Another kind beside it is not the credential's to judge.
        assert!(issued_selection_admits(
            "models:m1",
            &Scope::selected(&["models", "regions"]),
            [("models", "m1"), ("regions", "eu")]
        ));
        // Another value of the kind, alone or beside its own, or none of the kind: refused.
        assert!(!issued_selection_admits(
            "models:m1",
            &selected,
            [("models", "m2")]
        ));
        assert!(!issued_selection_admits(
            "models:m1",
            &selected,
            [("models", "m1"), ("models", "m2")]
        ));
        assert!(!issued_selection_admits(
            "models:m1",
            &Scope::selected(&["models", "regions"]),
            [("regions", "eu")]
        ));
        assert!(!issued_selection_admits(
            "models:m1",
            &selected,
            Vec::<(&str, &str)>::new()
        ));
        // The walk kind or a scope-none route's root term binds no selection.
        assert!(issued_selection_admits(
            "pools:small",
            &both,
            [("models", "m2")]
        ));
        assert!(issued_selection_admits(
            "streams:s1",
            &Scope::none(),
            Vec::<(&str, &str)>::new()
        ));
        for malformed in ["", "models", "models:", ":m1"] {
            assert!(
                !issued_selection_admits(malformed, &selected, [("models", "m1")]),
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn only_a_holder_data_route_takes_an_issued_credential() {
        assert!(holds_issued(&holder_route(Scope::walk("pools"))));
        let ticket_route = RouteRecord {
            who: Who::PRINCIPAL.with(Who::TICKET),
            ..holder_route(Scope::walk("pools"))
        };
        assert!(
            !holds_issued(&ticket_route),
            "a ticket route is judged once"
        );
        let anyone = RouteRecord {
            who: Who::OPTIONAL,
            ..holder_route(Scope::walk("pools"))
        };
        assert!(!holds_issued(&anyone));
        let admin = RouteRecord {
            class: RouteClass::Admin,
            who: Who::OPERATOR,
            ..holder_route(Scope::none())
        };
        assert!(!holds_issued(&admin));
    }

    #[tokio::test]
    async fn a_credential_issued_for_a_resource_admits_its_route_and_member_only() {
        let rig = rig().await;
        let route = holder_route(Scope::walk("pools"));

        // No credential: the holder chain judges the request.
        let judged = rig
            .verifier
            .verify_issued(&route, None, head(&[]), NOW + 1)
            .await;
        assert!(matches!(judged, TicketJudged::NoTicket), "{judged:?}");

        // A credential issued for a pool, on a route that walks pools.
        let ticket = rig.issue("pools:small").await;
        let judged = rig
            .verifier
            .verify_issued(&route, None, head(&bearer(&ticket)), NOW + 1)
            .await;
        let TicketJudged::Admitted(admitted) = judged else {
            panic!("an issued credential on its resource's route is admitted: {judged:?}")
        };
        assert_eq!(admitted.issued_for(), Some("pools:small"));
        assert_eq!(admitted.key().id, "key-issuer");
        assert_eq!(admitted.identity().subject(), "alice");
        assert_eq!(admitted.ticket_record(), b"plane-record");
        assert!(admitted.admits_member("small"));
        assert!(
            !admitted.admits_member("large"),
            "another member: the one 401"
        );

        // Single use, as on a ticket route.
        let again = rig
            .verifier
            .verify_issued(&route, None, head(&bearer(&ticket)), NOW + 2)
            .await;
        assert!(
            matches!(again, TicketJudged::Refused(TicketRefused::Replayed)),
            "{again:?}"
        );
    }

    #[tokio::test]
    async fn a_credential_issued_for_another_resource_is_the_one_401() {
        let rig = rig().await;
        let ticket = rig.issue("streams:s1").await;
        let route = holder_route(Scope::walk("pools"));
        let judged = rig
            .verifier
            .verify_issued(&route, Some("streams"), head(&bearer(&ticket)), NOW + 1)
            .await;
        assert!(
            matches!(judged, TicketJudged::Refused(TicketRefused::Invalid)),
            "{judged:?}"
        );
        let facts = judged.facts(&route, false);
        assert_eq!(facts.verified, Some(Verified::Denied));
    }

    #[tokio::test]
    async fn a_scope_none_holder_route_takes_a_credential_for_its_root_term() {
        let rig = rig().await;
        let route = holder_route(Scope::none());
        let ticket = rig.issue("streams:s1").await;
        // A plane that states no root term takes none: refused and spent.
        let judged = rig
            .verifier
            .verify_issued(&route, None, head(&bearer(&ticket)), NOW + 1)
            .await;
        assert!(
            matches!(judged, TicketJudged::Refused(TicketRefused::Invalid)),
            "{judged:?}"
        );
        let ticket = rig.issue("streams:s1").await;
        let judged = rig
            .verifier
            .verify_issued(&route, Some("streams"), head(&bearer(&ticket)), NOW + 1)
            .await;
        let TicketJudged::Admitted(admitted) = judged else {
            panic!("a credential for the root term is admitted: {judged:?}")
        };
        assert_eq!(admitted.issued_for(), Some("streams:s1"));
    }

    #[tokio::test]
    async fn a_route_that_is_no_holder_data_route_refuses_the_credential_unspent() {
        let rig = rig().await;
        let ticket = rig.issue("pools:small").await;
        let anyone = RouteRecord {
            who: Who::OPTIONAL,
            ..holder_route(Scope::walk("pools"))
        };
        let judged = rig
            .verifier
            .verify_issued(&anyone, None, head(&bearer(&ticket)), NOW + 1)
            .await;
        assert!(
            matches!(
                judged,
                TicketJudged::Refused(TicketRefused::RouteTakesNoTicket)
            ),
            "{judged:?}"
        );
        // Unspent: the same credential still opens its own route.
        let judged = rig
            .verifier
            .verify_issued(
                &holder_route(Scope::walk("pools")),
                None,
                head(&bearer(&ticket)),
                NOW + 2,
            )
            .await;
        assert!(matches!(judged, TicketJudged::Admitted(_)), "{judged:?}");
    }
}
