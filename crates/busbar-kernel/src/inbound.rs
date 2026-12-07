// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use foldhash::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::auth_calls::{AuthCalls, Strip, VerifiedIdentity};
use busbar_contract::kept::Text;
use busbar_contract::services::codes::{REFUSE_CHECK_FAILED, REFUSE_STOPPED};

use crate::guest::{GuestList, Line};
use crate::state::App;

mod derived;
pub mod http_projection;
pub mod native;
pub mod request_snapshot;
pub(crate) use derived::Derived;

/// One request's head, as a transport decoded it: neutral fields only.
#[derive(Default, PartialEq, Eq)]
pub struct Head {
    /// The method.
    pub method: String,
    /// The target's path, as received.
    pub target: String,
    /// The authority.
    pub authority: String,
    /// The query without `?`; `None` = absent.
    pub query: Option<String>,
    /// The field lines, in order: (name, value). A value may be a credential.
    pub fields: Fields,
}

/// Bytes ahead of each line in [`Fields`]: its name length and its value length, `u32` LE each.
const LINE_LENGTHS: usize = 8;
/// What one field line cost when each was its own `String` and `Vec`: the per-line charge kept.
const FIELD_DESCRIPTOR: usize = std::mem::size_of::<(String, Vec<u8>)>();
const _: () = assert!(FIELD_DESCRIPTOR >= LINE_LENGTHS);

/// A head's field lines, in order, copied once into ONE allocation (HEADER-COPY): per line its
/// name length and value length, then its name (text) and its value. A value may be a credential:
/// the whole buffer is wiped when it drops.
///
/// Custody (designer conditions, 2026-11-24):
/// - The capacity is fixed at construction ([`Fields::with_room`] takes exactly the room, or
///   nothing); [`Fields::push`] refuses a line that does not fit and asserts that it never
///   reallocated, so no unwiped earlier copy of a value is ever left behind by growth.
/// - The wipe covers the whole capacity on every exit (normal drop, a refusal part-way through a
///   decode, a dropped future, an unwind): drop hands the allocation to `SecureVec`, which zeroes
///   the spare room on adoption (never written: a line is only ever appended inside the room) and
///   wipes every written byte on its own drop.
/// - Every reader borrows ([`Fields::iter`] lends `(&str, &[u8])`); a reader that needs an owned
///   value copies it into wiping storage (`build_header_map`: `SecureVec`); a copy of the whole
///   is another `Fields`.
/// - The lengths are written by core only ([`Fields::push`], from the lengths of the slices it is
///   given); a length is never read from bytes a peer wrote.
/// - The buffer lives exactly as long as its [`Head`], as the per-line values did: the native
///   path's longest holder is the request's `RequestBinding` (`inbound::native`), the unit path's
///   the request admission's shared `Arc<Head>` (`AdmittedRequest::original`); both end with the
///   request.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Fields {
    bytes: Vec<u8>,
    count: usize,
}

impl Fields {
    /// Room for exactly `count` lines holding `bytes` name and value bytes in all, taken now;
    /// `None` when exactly that room cannot be taken.
    pub fn with_room(count: usize, bytes: usize) -> Option<Self> {
        let extent = count.checked_mul(LINE_LENGTHS)?.checked_add(bytes)?;
        let mut room = Vec::new();
        room.try_reserve_exact(extent).ok()?;
        if room.capacity() > extent {
            return None;
        }
        Some(Self {
            bytes: room,
            count: 0,
        })
    }
    /// Append one line inside the room already taken; `None` (and nothing appended) when it
    /// does not fit there: a line never grows the allocation.
    pub fn push(&mut self, name: &str, value: &[u8]) -> Option<()> {
        let lengths = (
            u32::try_from(name.len()).ok()?,
            u32::try_from(value.len()).ok()?,
        );
        let needed = LINE_LENGTHS
            .checked_add(name.len())?
            .checked_add(value.len())?;
        let room = self.bytes.capacity();
        if room - self.bytes.len() < needed {
            return None;
        }
        self.bytes.extend_from_slice(&lengths.0.to_le_bytes());
        self.bytes.extend_from_slice(&lengths.1.to_le_bytes());
        self.bytes.extend_from_slice(name.as_bytes());
        self.bytes.extend_from_slice(value);
        // The room is fixed at construction: a growth would leave an unwiped copy behind.
        assert_eq!(
            self.bytes.capacity(),
            room,
            "a field line reallocated its buffer"
        );
        self.count += 1;
        Some(())
    }
    /// The number of lines.
    pub fn len(&self) -> usize {
        self.count
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
    /// The lines in order, borrowed: (name, value).
    pub fn iter(&self) -> FieldLines<'_> {
        FieldLines {
            rest: &self.bytes,
            left: self.count,
        }
    }
    /// The request bytes these lines are charged: every name and value byte, any unused room, and
    /// one `(String, Vec<u8>)` descriptor per line, as when each line was its own allocation. Never
    /// below this allocation's own size (a descriptor outweighs a line's lengths).
    pub fn charge(&self) -> Option<usize> {
        self.bytes
            .capacity()
            .checked_sub(self.count.checked_mul(LINE_LENGTHS)?)?
            .checked_add(self.count.checked_mul(FIELD_DESCRIPTOR)?)
    }
}

impl Drop for Fields {
    fn drop(&mut self) {
        // Values may be credentials: the buffer goes into custody, whose drop wipes it.
        drop(busbar_contract::secure::SecureVec::from(std::mem::take(
            &mut self.bytes,
        )));
    }
}

/// Lines given as owned pairs (tests, built heads): copied into one exactly sized allocation.
impl From<Vec<(String, Vec<u8>)>> for Fields {
    fn from(lines: Vec<(String, Vec<u8>)>) -> Self {
        let bytes = lines
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum();
        let mut fields = Self::with_room(lines.len(), bytes).expect("room for the field lines");
        for (name, value) in &lines {
            fields.push(name, value).expect("a line inside its room");
        }
        fields
    }
}

impl FromIterator<(String, Vec<u8>)> for Fields {
    fn from_iter<I: IntoIterator<Item = (String, Vec<u8>)>>(lines: I) -> Self {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "test and built-head constructor, never the listener's path (it fills Fields::with_room against its capped head): one descriptor per owned line the caller already allocated, sized once into the exact copy"
            )
        )]
        Self::from(lines.into_iter().collect::<Vec<_>>())
    }
}

impl<'a> IntoIterator for &'a Fields {
    type Item = (&'a str, &'a [u8]);
    type IntoIter = FieldLines<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// The lines of a [`Fields`], in order.
#[derive(Clone)]
pub struct FieldLines<'a> {
    rest: &'a [u8],
    left: usize,
}

impl<'a> Iterator for FieldLines<'a> {
    type Item = (&'a str, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let (lengths, rest) = self.rest.split_first_chunk::<LINE_LENGTHS>()?;
        let (name, value) = lengths.split_at(4);
        let name = usize::try_from(u32::from_le_bytes(name.try_into().ok()?)).ok()?;
        let value = usize::try_from(u32::from_le_bytes(value.try_into().ok()?)).ok()?;
        let (name, rest) = rest.split_at_checked(name)?;
        let (value, rest) = rest.split_at_checked(value)?;
        self.rest = rest;
        self.left = self.left.saturating_sub(1);
        // Only `push` writes lines and it writes names from text, so every name reads as text.
        Some((std::str::from_utf8(name).ok()?, value))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl ExactSizeIterator for FieldLines<'_> {}

impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Head")
            .field("method", &self.method)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl Drop for Head {
    fn drop(&mut self) {
        // Each credential-bearing part goes into custody, whose drop wipes it.
        drop(busbar_contract::secure::SecureString::from(std::mem::take(
            &mut self.target,
        )));
        if let Some(query) = self.query.take() {
            drop(busbar_contract::secure::SecureString::from(query));
        }
        // The field lines wipe themselves (`Fields`'s drop).
    }
}

/// A deep copy of every field, counted (SINGLE-PATH SP-A2): units share their heads, so a copy
/// is a cost the probes see.
impl Clone for Head {
    fn clone(&self) -> Self {
        busbar_contract::stage_probe::tick(busbar_contract::stage_probe::Derive::HeadCopy);
        self.duplicate()
    }
}

impl Head {
    /// The copy behind [`Clone`], uncounted.
    fn duplicate(&self) -> Self {
        Self {
            method: self.method.clone(),
            target: self.target.clone(),
            authority: self.authority.clone(),
            query: self.query.clone(),
            fields: self.fields.clone(),
        }
    }
}

/// A refusal's bytes: the status, the head fields in order, the body. The transport frames them
/// verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The opaque status in the selected transport claim's numbering.
    pub status: u32,
    /// The head fields: (name, value).
    pub fields: Vec<(String, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Refusal {
    #[must_use]
    pub fn of(resp: axum::response::Response) -> Self {
        // A refusal response is copied once into its owned wire refusal: cold.
        crate::cold::host::inbound_refusal_of(resp)
    }
}

/// A refusal the kernel answered, as its sink is told it: the unit it refused (none for a request
/// that matched no line or was refused before any), whose listener, which line and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedUnit {
    /// Verified principal, when authentication had resolved one. Never a credential.
    pub principal: Option<String>,
    /// The selected claimant's declared audit class, before decode.
    pub audit_kind: busbar_contract::caps::OpClassId,
    /// The listener generation pinned by the first handle call.
    pub generation: u64,
    /// Structural refusal facts, independent of a transport status.
    pub step: busbar_contract::caps::StepName,
    pub reason: busbar_contract::caps::ReasonCode,
    /// The refused unit; `None` when the request had none.
    pub unit: Option<u64>,
    /// The listener's owner.
    pub owner: u64,
    /// The line; [`LINE_NONE`](busbar_contract::services::codes::service::LINE_NONE) for no route.
    pub line: u32,
    /// `REFUSE_*`.
    pub cause: u32,
    /// The status answered.
    pub status: u32,
}

/// The first-auth unit's terminal ownership. A successful driver handoff consumes it;
/// otherwise its last owner records one refusal, including cancellation before dispatch.
struct PendingUnit {
    principal: Mutex<Option<String>>,
    audit_kind: busbar_contract::caps::OpClassId,
    unit: u64,
    generation: u64,
    owner: u64,
    line: u32,
    state: std::sync::atomic::AtomicU8,
    sink: RefusedSink,
}

impl PendingUnit {
    fn refuse(
        &self,
        step: busbar_contract::caps::StepName,
        reason: busbar_contract::caps::ReasonCode,
        cause: u32,
        status: u32,
    ) {
        if self
            .state
            .compare_exchange(
                0,
                2,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
        {
            let principal = self
                .principal
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            (self.sink)(&RefusedUnit {
                principal,
                audit_kind: self.audit_kind,
                unit: Some(self.unit),
                generation: self.generation,
                owner: self.owner,
                line: self.line,
                step,
                reason,
                cause,
                status,
            });
        }
    }
}

impl Drop for PendingUnit {
    fn drop(&mut self) {
        self.refuse(
            busbar_contract::caps::StepName::Arrival,
            busbar_contract::caps::ReasonCode::ClientGone,
            REFUSE_STOPPED,
            0,
        );
    }
}

pub type RefusedSink = Arc<dyn Fn(&RefusedUnit) + Send + Sync>;

/// The opened auths a listener's lines name, by name.
pub type Auths = HashMap<String, Arc<dyn AuthCalls>>;

/// One listener's table at one generation.
#[derive(Clone)]
pub struct Listener {
    /// The sealed guest list.
    pub guests: GuestList,
    /// The opened auths a line names, by name.
    pub auths: Auths,
    /// The size gate's limit: a `HeadBody` line holds the body to it (l.940).
    pub body_limit: u64,
    /// The generation's application state: its mount table shapes the refusals, its governance
    /// holds the replay claims.
    pub app: Arc<App>,
    /// The door routes' unit-less refusals: a claimant's 401 under its refusal wire format.
    pub door_refusals: Vec<crate::plane_routes::PlaneRefusalSpec>,
    /// Each line's handle id, in the list's order, as the root minted it from the ref-id space's
    /// line half (nonzero, the binding bit clear).
    pub ids: Vec<u64>,
    /// Whether a request's path is answered by a wire format that signs, supplied by [`SignedIngress`].
    pub signed_ingress: SignedIngress,
    /// Physical claimant resolution. Absent only for the original root listener API.
    pub scope: Option<ListenerScope>,
}

pub type ListenerAdmission =
    Arc<dyn Fn(&App, &Head) -> Option<crate::plane_driver::dispatch::PlaneAdmission> + Send + Sync>;

pub type NeutralRefuse = Arc<
    dyn Fn(
            &Arc<App>,
            &crate::plane_routes::KernelRefusal<'_>,
        ) -> Option<crate::plane_driver::Rendered>
        + Send
        + Sync,
>;

/// Host-only route ownership retained with one listener generation.
#[derive(Clone)]
pub struct ListenerScope {
    /// Audit class of a sealed line, retained with the same dispatcher.
    pub audit_kind: Option<Arc<dyn Fn(u32) -> busbar_contract::caps::OpClassId + Send + Sync>>,
    /// Neutral refusal producer retained with the same sealed data dispatcher.
    pub neutral_refuse: Option<NeutralRefuse>,
    /// Resolve the selected claimant's own audience, never another listener's path match.
    pub admission: ListenerAdmission,
    /// Whether the root's legacy fallback surface is physically present.
    pub legacy_fallback: bool,
    /// Refusal producer retained with this listener generation and its sealed claims.
    pub refuse: Option<crate::plane_routes::PlaneRefuseByPathFn>,
}

impl Listener {
    fn resolve_admission(
        &self,
        head: &Head,
    ) -> Option<crate::plane_driver::dispatch::PlaneAdmission> {
        self.scope.as_ref().map_or_else(
            || self.app.planes.admission_for(&head.target).cloned(),
            |scope| (scope.admission)(&self.app, head),
        )
    }
}

impl std::fmt::Debug for Listener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Listener")
            .field("lines", &self.guests.lines().len())
            .field("body_limit", &self.body_limit)
            .finish_non_exhaustive()
    }
}

/// THE IDENTITY a unit was admitted under, first-hand: the provider (the line's auth name) and
/// who it identified, without its credential (held apart).
#[derive(Debug, Clone, PartialEq)]
pub struct Admitted {
    /// The provider name.
    pub provider: Text,
    /// The identity, its credential taken out.
    pub identity: VerifiedIdentity,
    /// The governance key the `keys` arm resolved (the one verdict that carries one, as 1.5.5's
    /// chain did); `None` for every plugin position.
    pub resolved: Option<Arc<crate::governance::VirtualKey>>,
    pub signed_authority: Option<crate::auth::SignedRequestAuthority>,
}

/// A host-claimed request admission. Only a successful hand-in can create one; plugins never
/// receive this Rust value. Its application snapshot belongs to this request across reloads.
#[derive(Clone)]
pub struct RequestAdmission {
    pub(crate) inner: Arc<AdmittedRequest>,
}

pub(crate) struct AdmittedRequest {
    pending: Arc<PendingUnit>,
    line: u32,
    table: Arc<Table>,
    pub(crate) admitted: Option<Admitted>,

    pub(crate) signed: bool,
    /// The unit's heads, shared with it rather than copied (SINGLE-PATH SP-A2).
    pub(crate) original: Arc<Head>,
    handed: Arc<Head>,
    /// What the unit derived from `original`, carried from its auth calls (SP-A1 / SP-AU1).
    derived: Arc<Derived>,
    pub(crate) strips: Arc<[Strip]>,
    replay: Option<Arc<ReplayAdmission>>,
    deadline: Option<std::time::Instant>,
    alive: Arc<std::sync::atomic::AtomicBool>,
}

struct ReplayAdmission {
    pending: crate::auth::PendingClaim,
    won: tokio::sync::OnceCell<bool>,
    execution: std::sync::OnceLock<Arc<crate::auth::native_admin::ExecutionAdmission>>,
}

impl RequestAdmission {
    /// Identity minted before the first verdict, retained through dispatch and exit.
    #[must_use]
    pub fn unit_key(&self) -> busbar_contract::UnitKey {
        busbar_contract::UnitKey::new(self.inner.pending.unit)
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.pending.generation
    }

    /// The selected claimant's sealed pre-decode audit class.
    #[must_use]
    pub fn audit_kind(&self) -> busbar_contract::caps::OpClassId {
        self.inner.pending.audit_kind
    }

    /// Verified attribution, excluding credentials.
    #[must_use]
    pub fn principal_id(&self) -> Option<String> {
        self.inner
            .pending
            .principal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The admin walk claims only after scope/approval; every projection shares one result.
    pub async fn claim_admin_replay(&self) -> bool {
        self.claim_replay().await
    }

    /// Successful native execution custody stays attached to this one admitted request.
    pub fn admin_execution(&self) -> Option<Arc<crate::auth::native_admin::ExecutionAdmission>> {
        self.inner.replay.as_ref()?.execution.get().cloned()
    }

    /// Transfer terminal audit ownership to the teller exactly once.
    pub fn begin_execution(&self) -> bool {
        use busbar_contract::caps::{ReasonCode, StepName};
        let reason = if !self.inner.alive.load(std::sync::atomic::Ordering::Acquire) {
            Some(ReasonCode::ClientGone)
        } else if self
            .inner
            .deadline
            .is_some_and(|at| deadline_passed(Some(at)))
        {
            Some(ReasonCode::DeadlineExceeded)
        } else {
            None
        };
        if let Some(reason) = reason {
            self.refuse(StepName::Arrival, reason);
            return false;
        }
        self.inner
            .pending
            .state
            .compare_exchange(
                0,
                1,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
    }

    /// Finish a host refusal before the teller has taken ownership.
    pub fn refuse(
        &self,
        step: busbar_contract::caps::StepName,
        reason: busbar_contract::caps::ReasonCode,
    ) {
        self.inner
            .pending
            .refuse(step, reason, REFUSE_CHECK_FAILED, 0);
    }

    /// The exact sealed line that admitted this request, retained across publication.
    #[must_use]
    pub fn selected_line(&self) -> &Line {
        &self.inner.table.listener.guests.lines()[self.inner.line as usize]
    }

    /// The verified head after the transport stripped consumed credentials.
    #[must_use]
    pub fn head(&self) -> &Head {
        &self.inner.handed
    }

    #[must_use]
    pub fn deadline(&self) -> Option<std::time::Instant> {
        self.inner.deadline
    }

    #[must_use]
    pub fn ticket_prefix(&self) -> Option<&str> {
        self.inner
            .table
            .doors
            .door_ticket_for_token(&self.inner.original.target, &self.inner.original.method)
    }

    #[must_use]
    pub fn body_limit(&self) -> u64 {
        self.inner.table.listener.body_limit
    }

    pub(crate) fn plane_admission(&self) -> Option<&crate::plane_driver::dispatch::PlaneAdmission> {
        self.inner
            .derived
            .admission(&self.inner.table.listener, &self.inner.original)
    }

    /// The original (unstripped) head as an HTTP header map, built once per unit.
    pub(crate) fn original_headers(&self) -> &axum::http::HeaderMap {
        self.inner.derived.headers(&self.inner.original)
    }

    /// The door ticket this unit's auth point verified, with the record it read (SP-AU3).
    pub(crate) fn carried_ticket(&self) -> Option<&crate::governance::VerifiedTicket> {
        self.inner.derived.ticket()
    }

    /// The client token the original head carries (carriers only), read once per unit.
    pub(crate) fn client_token(&self) -> Option<&str> {
        self.inner
            .derived
            .client_token(&self.inner.table.listener.app, &self.inner.original)
    }

    pub fn app(&self) -> Arc<App> {
        Arc::clone(&self.inner.table.listener.app)
    }

    pub(crate) fn verdict(&self) -> crate::auth::ChainVerdict {
        admission_verdict(self.inner.admitted.as_ref())
    }

    pub(crate) async fn claim_replay(&self) -> bool {
        claim_request_replay(
            &self.inner.alive,
            self.inner.replay.as_deref(),
            self.inner.deadline,
        )
        .await
    }
}

fn admission_verdict(admitted: Option<&Admitted>) -> crate::auth::ChainVerdict {
    match admitted {
        None => crate::auth::ChainVerdict::Open,
        Some(admitted) => crate::auth::ChainVerdict::Identified {
            module: admitted.provider.clone(),
            principal: admitted.resolved.as_ref().map_or_else(
                || busbar_contract::auth::Principal {
                    id: admitted.identity.subject.clone(),
                    name: admitted.identity.name.clone(),
                    roles: admitted.identity.groups.clone(),
                    ttl_secs: admitted.identity.ttl_secs,
                },
                |key| crate::auth::principal_from_vkey(key),
            ),
            resolved: admitted.resolved.clone(),
            signed_authority: admitted.signed_authority.clone(),
        },
    }
}

async fn claim_request_replay(
    alive: &std::sync::atomic::AtomicBool,
    replay: Option<&ReplayAdmission>,
    deadline: Option<std::time::Instant>,
) -> bool {
    if !alive.load(std::sync::atomic::Ordering::Acquire) {
        return false;
    }
    if deadline_passed(deadline) {
        return false;
    }
    let Some(replay) = replay else {
        return true;
    };
    let won = until_deadline(
        deadline,
        replay.won.get_or_init(|| async {
            match replay.pending.complete_admin().await {
                Ok(execution) => {
                    let _ = replay.execution.set(Arc::new(execution));
                    true
                }
                Err(_) => false,
            }
        }),
    )
    .await
    .copied()
    .unwrap_or(false);
    won && alive.load(std::sync::atomic::Ordering::Acquire)
}

/// Whether `deadline` has passed: the inbound walk's one clock seam. Each stage asks at its own
/// moment, because the walk awaits plugins between the stages.
fn deadline_passed(deadline: Option<std::time::Instant>) -> bool {
    let Some(deadline) = deadline else {
        return false;
    };
    let now = busbar_contract::mono_instant::instant_at(crate::store::monotonic_ns());
    now >= deadline
}

pub(crate) struct Table {
    pub(crate) listener: Listener,
    pub(crate) doors: crate::core_routes::CoreRouteTable,
}

async fn until_deadline<F: Future>(
    deadline: Option<std::time::Instant>,
    future: F,
) -> Option<F::Output> {
    match (deadline, tokio::runtime::Handle::try_current()) {
        (Some(deadline), Ok(_)) => {
            tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
                .await
                .ok()
        }
        _ => Some(future.await),
    }
}

pub type SignedIngress = Arc<dyn Fn(&App, &str) -> bool + Send + Sync>;

struct FieldBytes(busbar_contract::secure::SecureVec);

impl AsRef<[u8]> for FieldBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

fn build_header_map(head: &Head) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    for (n, v) in &head.fields {
        if let (Ok(n), Ok(v)) = (
            axum::http::HeaderName::from_bytes(n.as_bytes()),
            axum::http::HeaderValue::from_maybe_shared(bytes::Bytes::from_owner(FieldBytes(
                busbar_contract::secure::SecureVec::from(v),
            ))),
        ) {
            let mut v = v;
            v.set_sensitive(true);
            headers.append(n, v);
        }
    }
    headers
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/inbound_owner_policies.rs"]
mod owner_policies;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/inbound_fields_custody.rs"]
mod fields_custody;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod limit_bounds {
    use super::*;

    #[test]
    fn field_descriptor_is_the_size_of_one_field_line_pair() {
        assert_eq!(FIELD_DESCRIPTOR, std::mem::size_of::<(String, Vec<u8>)>());
        if cfg!(target_pointer_width = "64") {
            assert_eq!(FIELD_DESCRIPTOR, 48);
        }
        // A head of N field lines is charged exactly its name and value bytes plus N descriptors.
        for lines in [1usize, 3, 7] {
            let owned: Vec<(String, Vec<u8>)> = (0..lines)
                .map(|n| (format!("name-{n}"), vec![b'v'; 5 + n]))
                .collect();
            let bytes: usize = owned
                .iter()
                .map(|(name, value)| name.len() + value.len())
                .sum();
            let fields = Fields::from(owned);
            assert_eq!(fields.len(), lines);
            let per_line = if cfg!(target_pointer_width = "64") {
                48
            } else {
                FIELD_DESCRIPTOR
            };
            assert_eq!(fields.charge(), Some(bytes + lines * per_line));
        }
    }

    #[test]
    fn line_lengths_admits_n_and_refuses_n_plus_one() {
        assert_eq!(LINE_LENGTHS, 8);
        // Exactly the 8 length bytes fit an empty line in a room of 8.
        let mut at_limit = Fields::with_room(1, 0).expect("room of exactly 8");
        assert!(at_limit.push("", b"").is_some(), "8 bytes fit a room of 8");
        assert_eq!(at_limit.len(), 1);
        // One more byte (a 1-byte name) needs 9 and is refused, nothing appended.
        let mut over = Fields::with_room(1, 0).expect("room of exactly 8");
        assert!(
            over.push("a", b"").is_none(),
            "9 bytes do not fit a room of 8"
        );
        assert!(over.is_empty());
        // The prefix of a stored line is exactly 8 bytes: name length then value length, u32 LE.
        let mut one = Fields::with_room(1, 3).expect("room of 11");
        assert!(one.push("n", b"vv").is_some());
        assert_eq!(one.bytes.len(), 8 + 3);
        assert_eq!(&one.bytes[..8], &[1, 0, 0, 0, 2, 0, 0, 0]);
    }
}
