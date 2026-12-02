// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Route auth, identity and refusals over the plane port (IF §12.11, §12.15; PLANE-DRIVER.md slice 3).
//!
//! [`effective_classes`] picks the class set a route runs under from its core admission bits
//! (`busbar_ports::plane::route_who`, derived from the route's caller class) and the operator's
//! `routes.<id>.auth`; [`classify`] picks the one class one request runs under (on a HOLDER route a credential
//! core issued is decided per request); [`admit`] runs that class and answers what `PlaneIn` carries
//! ([`Admitted`]: `auth`, `identity`, `ticket_record`) or the [`ClientRefusal`] the request gets. A refusal is
//! rendered by the plane in its own wire format (`render(RENDER_REFUSAL)`, [`refuse`]); [`plain_refusal`] is core's
//! own text when the plane cannot render it.
//!
//! The verified principal is an input: the data auth chain (`auth/chain_run.rs`) runs before this and hands its
//! outcome in as a [`Principal`]. Issued credentials come through [`TicketDoor`], which the plane instance's boot
//! binds to `plane_grants::Tickets` under the instance's own caller.
//!
//! A credential core issued (I_ISSUE_FOR_RESOURCE) is not a class of its own: no caller class derives
//! `route_who::TICKET`. On a HOLDER route (`route_who::PRINCIPAL`) it is one step of the HOLDER chain: a bearer
//! holding core's marker is redeemed at the instance's door and admitted only when the resource sealed in it names
//! a resource of THAT route ([`IssuedFor`]). An instance with no ticket store or signing key has a door that knows
//! no ticket, so its HOLDER routes run principal-only.

use std::sync::Arc;

use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::fail::refused::{
    R_AUTH_REQUIRED, R_BAD_CREDENTIAL, R_EXPIRED, R_POLICY, R_REPLAYED,
};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::RENDER_REFUSAL;
use busbar_plugin_sdk::records::Reply;
use busbar_ports::auth::Identity;
use busbar_ports::codec::plane::encode_refusal;
use busbar_ports::plane::route_who::{
    OPERATOR, OPTIONAL, PRINCIPAL, PUBLIC, SIGNED_INGRESS, TICKET,
};
use busbar_ports::plane::PlaneIn;
use busbar_ports::PortError;

use super::port_session::{render, Calls, Effects, SessionError, ToClient};
use crate::auth::route_record::Scope;
use crate::plane_grants::{TicketAdmitted, TicketDenied};
use crate::refusal::{ClientRefusal, RefusalMap};

/// The route's admission bits or the operator's `routes.<id>.auth` names no usable class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassConfig;

/// The effective class set (§12.11): the operator's choice when it lies inside `mask` (the route's core admission
/// bits, `route_who`) and is not empty, else the lowest bit of `mask`. No class adds `route_who::TICKET`: a
/// credential core issued is a step of the HOLDER chain ([`classify`]), not a class of the route.
pub fn effective_classes(mask: u32, configured: Option<u32>) -> Result<u32, ClassConfig> {
    if mask == 0 {
        return Err(ClassConfig);
    }
    match configured {
        Some(set) if set != 0 && set & !mask == 0 => Ok(set),
        Some(_) => Err(ClassConfig),
        None => Ok(mask.isolate_lowest_one()),
    }
}

/// Where a credential core issued is redeemed on one route and what it may be good for: `door` is the plane
/// instance's ticket door; the resource sealed in the credential (`<kind>:<value>`, I_ISSUE_FOR_RESOURCE's
/// IR_RESOURCE) must name a kind of the route's scope (its walk kind or one of its selected kinds) or, on a route
/// whose scope is none, the plane's root term; and, once the request names its member, that member.
/// [`IssuedFor::nothing`] redeems nothing (a line, an admin route, an instance with no ticket store).
#[derive(Clone, Copy)]
pub struct IssuedFor<'a> {
    door: &'a dyn TicketDoor,
    scope: Option<&'a Scope>,
    root_term: Option<&'a str>,
    member: Option<&'a str>,
}

impl std::fmt::Debug for IssuedFor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedFor")
            .field("scope", &self.scope)
            .field("root_term", &self.root_term)
            .field("member", &self.member)
            .finish_non_exhaustive()
    }
}

impl<'a> IssuedFor<'a> {
    /// No issued credential is redeemed or good on this route: the door knows no ticket.
    #[must_use]
    pub const fn nothing() -> Self {
        Self {
            door: &NoTickets,
            scope: None,
            root_term: None,
            member: None,
        }
    }

    /// The instance's `door`, the route's scope as its record states it, and the plane's root term (D_ROOT_TERM)
    /// for a scope-none route.
    #[must_use]
    pub const fn route(
        door: &'a dyn TicketDoor,
        scope: &'a Scope,
        root_term: Option<&'a str>,
    ) -> Self {
        Self {
            door,
            scope: Some(scope),
            root_term,
            member: None,
        }
    }

    /// The member the request names (W_MEMBER): the sealed value must be it.
    #[must_use]
    pub const fn member(self, member: &'a str) -> Self {
        Self {
            member: Some(member),
            ..self
        }
    }

    /// The door the route's issued credentials are redeemed at.
    #[must_use]
    pub fn door(&self) -> &'a dyn TicketDoor {
        self.door
    }

    /// The sealed resource `<kind>:<value>` names a resource of this route.
    #[must_use]
    pub fn names(&self, sealed: &str) -> bool {
        let Some(scope) = self.scope else {
            return false;
        };
        let Some((kind, value)) = sealed.split_once(':') else {
            return false;
        };
        if kind.is_empty() || value.is_empty() {
            return false;
        }
        let kind_ok = if scope.is_none() {
            self.root_term == Some(kind)
        } else {
            scope.kinds().any(|k| k == kind)
        };
        kind_ok && self.member.is_none_or(|m| m == value)
    }

    /// The admitted ticket's identity carries the resource sealed in it (its `scope` claim) and it names a resource
    /// of this route.
    fn admits(&self, identity: &Identity) -> bool {
        sealed_resource(identity).is_some_and(|sealed| self.names(sealed))
    }
}

/// The resource sealed in an admitted ticket (its `scope` claim, `<kind>:<value>`), as its identity carries it.
fn sealed_resource(identity: &Identity) -> Option<&str> {
    identity
        .claims()
        .find(|(name, _)| *name == "scope")
        .and_then(|(_, sealed)| std::str::from_utf8(sealed).ok())
}

/// The tickets one plane instance admits.
pub trait TicketDoor: Send + Sync {
    /// Pure: the credential holds core's ticket marker.
    fn is_ticket(&self, credential: &str) -> bool;
    fn admit<'a>(
        &'a self,
        audience: &'a str,
        credential: &'a str,
        now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>>;
}

/// A door that knows no ticket (a line, or an instance with no ticket store or signing key): its HOLDER routes run
/// principal-only.
pub struct NoTickets;

impl TicketDoor for NoTickets {
    fn is_ticket(&self, _credential: &str) -> bool {
        false
    }

    fn admit<'a>(
        &'a self,
        _audience: &'a str,
        _credential: &'a str,
        _now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        Box::pin(async { Err(TicketDenied::Invalid) })
    }
}

/// The one class this request runs under. A HOLDER route (`PRINCIPAL` alone) reads the request's credential: one
/// holding core's ticket marker, at a door that knows tickets, runs the issued-credential step (`TICKET`); anything
/// else runs PRINCIPAL. Any other set runs its lowest bit.
#[must_use]
pub fn classify(effective: u32, bearer: Option<&str>, tickets: &dyn TicketDoor) -> u32 {
    if effective == PRINCIPAL {
        return if bearer.is_some_and(|b| tickets.is_ticket(b)) {
            TICKET
        } else {
            PRINCIPAL
        };
    }
    effective.isolate_lowest_one()
}

/// The `Authorization: Bearer` credential among `headers` (name case-insensitive, scheme case-insensitive).
pub fn bearer<'a>(mut headers: impl Iterator<Item = (&'a str, &'a [u8])>) -> Option<&'a str> {
    headers.find_map(|(name, value)| {
        if !name.eq_ignore_ascii_case("authorization") {
            return None;
        }
        let value = std::str::from_utf8(value).ok()?;
        let (scheme, rest) = value.split_once(' ')?;
        scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
    })
}

/// Who a request is served as: the owner of the subject text, shared, never copied.
#[derive(Clone, Debug)]
pub enum Subject {
    /// The auth chain's principal.
    Principal(Arc<busbar_contract::auth::Principal>),
    /// A name already shared (a carrier's principal).
    Shared(Arc<str>),
    /// A governance key: its id.
    Key(Arc<busbar_contract::records::VirtualKey>),
    /// A DATA request's verified identity: its subject.
    Identity(Identity),
}

impl Subject {
    /// The subject's text: its ID_SUBJECT.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Subject::Principal(p) => &p.id,
            Subject::Shared(s) => s,
            Subject::Key(k) => &k.id,
            Subject::Identity(i) => i.subject(),
        }
    }
}

/// What the data auth chain made of the request's credential.
#[derive(Debug)]
pub enum Principal {
    /// Verified: who it is.
    Verified(Subject),
    /// No credential, or every auth instance answered NOT_MINE.
    Anonymous,
    /// An auth instance refused it: its kind code.
    Rejected(u32),
}

/// The credential a request presented, borrowed from its header for the length of one admission: it owns no
/// allocation to wipe and prints as nothing.
#[derive(Clone, Copy)]
pub struct Presented<'a>(&'a str);

impl<'a> Presented<'a> {
    #[must_use]
    pub fn new(credential: &'a str) -> Self {
        Self(credential)
    }

    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

impl std::fmt::Debug for Presented<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Presented(..)")
    }
}

/// What the request carries into admission.
#[derive(Debug)]
pub struct Credentials<'a> {
    pub bearer: Option<Presented<'a>>,
    pub principal: Principal,
    /// An operator principal is present (`route_who::OPERATOR`).
    pub operator: bool,
    /// A signed route's verdict from the auth instance core config binds it to: `Some(verified)`, `None` when no
    /// check ran.
    pub signed: Option<bool>,
}

/// An admitted request: the class it ran under and what the plane is handed.
pub struct Admitted {
    pub auth: u32,
    pub(super) delegated: bool,
    /// `None`: the plane is handed no identity.
    pub identity: Option<Identity>,
    ticket_record: Option<SecureVec>,
    /// The resource (`<kind>:<value>`) sealed in the credential core issued that admitted the request on a HOLDER
    /// route; `None` for every other admission. The session binds the request's walk to its member
    /// (`port_serve::issued_walk`).
    issued_for: Option<Box<str>>,
}

/// The class and the identity's length: the identity bytes and the ticket record are credentials-adjacent and
/// never print.
impl std::fmt::Debug for Admitted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admitted")
            .field("auth", &self.auth)
            .field("identity_len", &self.identity_records().len())
            .finish_non_exhaustive()
    }
}

impl Admitted {
    /// A verified, unbilled request keeps the identity its native authorization judged.
    pub(crate) fn verified(auth: u32, identity: Identity) -> Self {
        Self {
            auth,
            identity: Some(identity),
            ticket_record: None,
            issued_for: None,
            delegated: false,
        }
    }

    /// The admission of a request a core ticket already admitted at its route's native desk
    /// (`auth::native_ticket`): the ticket's identity and the record its plane stored at the mint. The ticket is
    /// spent there, once; nothing is redeemed again here.
    #[must_use]
    pub(crate) fn ticket(identity: Identity, record: &[u8]) -> Self {
        Self {
            auth: TICKET,
            identity: Some(identity),
            ticket_record: (!record.is_empty()).then(|| SecureVec::from(record)),
            issued_for: None,
            delegated: false,
        }
    }

    /// This admission, made by a credential core issued for `resource` (the route's native desk judged it).
    #[must_use]
    pub(crate) fn with_issued_for(mut self, resource: Option<&str>) -> Self {
        self.issued_for = resource.map(Box::from);
        self
    }

    /// The resource (`<kind>:<value>`) the credential core issued that admitted this request was issued for; `None`
    /// when no issued credential admitted it.
    #[must_use]
    pub fn issued_for(&self) -> Option<&str> {
        self.issued_for.as_deref()
    }

    /// `PlaneIn::identity`: the identity records, empty when there is none.
    #[must_use]
    pub fn identity_records(&self) -> &[u8] {
        self.identity
            .as_ref()
            .map_or(&[], Identity::identity_records)
    }

    /// `PlaneReq.ticket_record`: non-empty only for a ticket that carried one.
    #[must_use]
    pub fn ticket_record(&self) -> &[u8] {
        self.ticket_record.as_deref().unwrap_or_default()
    }
}

/// One ID_SUBJECT record in a fresh `Vec`, as the base built it: tests compare `Identity::of_subject` with it and
/// hand it where a test needs identity bytes.
#[cfg(test)]
#[must_use]
pub(crate) fn subject_identity(subject: &str) -> Vec<u8> {
    use busbar_plugin_sdk::records::Writer;
    let mut w = Reply::with_capacity(16 + subject.len());
    // A Reply refuses only past its 16 MiB cap; a subject is bounded far below it.
    let put = w.put_text(busbar_plugin_sdk::records::tag::ID_SUBJECT, subject);
    debug_assert!(put.is_ok(), "a subject identity fits a Reply");
    w.as_bytes().to_vec()
}

fn ticket_refusal(route: u32, denied: TicketDenied, refusals: &dyn RefusalMap) -> ClientRefusal {
    match denied {
        TicketDenied::Invalid => refusals.for_core(route, R_BAD_CREDENTIAL),
        TicketDenied::Expired => refusals.for_core(route, R_EXPIRED),
        TicketDenied::Replayed => refusals.for_core(route, R_REPLAYED),
        // The store could not be reached: fail closed as an unavailable backend, never as a credential verdict.
        TicketDenied::Unavailable => refusals.for_port(
            route,
            &PortError::Failed {
                code: F_UNAVAILABLE,
                text: "ticket store unavailable".into(),
                retry_after_s: None,
                backend_status: None,
                error: None,
            },
        ),
    }
}

/// Runs the class `classify` picked and answers `PlaneIn`'s auth, identity and ticket record, or the refusal.
/// On a HOLDER route a credential core issued is redeemed at `issued`'s door and admitted only when the resource
/// sealed in it is one `issued` names; any other issued credential is the one 401 (`R_BAD_CREDENTIAL`). A ticket
/// refusal is final: it is never retried as PRINCIPAL.
pub async fn admit(
    route: u32,
    effective: u32,
    creds: &Credentials<'_>,
    issued: IssuedFor<'_>,
    refusals: &dyn RefusalMap,
    audience: &str,
    now_s: u64,
) -> Result<Admitted, ClientRefusal> {
    let class = classify(effective, creds.bearer.map(|b| b.as_str()), issued.door());
    let admitted = |identity: Option<Identity>| Admitted {
        auth: class,
        identity,
        ticket_record: None,
        issued_for: None,
        delegated: false,
    };
    match class {
        PRINCIPAL => match &creds.principal {
            Principal::Verified(subject) => {
                Ok(admitted(Some(Identity::of_subject(subject.as_str()))))
            }
            Principal::Anonymous => Err(refusals.for_core(route, R_AUTH_REQUIRED)),
            Principal::Rejected(code) => Err(refusals.for_auth(route, *code)),
        },
        OPTIONAL => match &creds.principal {
            Principal::Verified(subject) => {
                Ok(admitted(Some(Identity::of_subject(subject.as_str()))))
            }
            Principal::Anonymous => Ok(admitted(None)),
            Principal::Rejected(code) => Err(refusals.for_auth(route, *code)),
        },
        PUBLIC => Ok(admitted(None)),
        TICKET => {
            let Some(credential) = creds.bearer else {
                return Err(refusals.for_core(route, R_AUTH_REQUIRED));
            };
            match issued
                .door()
                .admit(audience, credential.as_str(), now_s)
                .await
            {
                // Issued for another route's resource: the same answer as a credential that does not open.
                Ok(t) if !issued.admits(&t.identity) => {
                    Err(refusals.for_core(route, R_BAD_CREDENTIAL))
                }
                Ok(t) => Ok(Admitted {
                    delegated: false,
                    auth: class,
                    // Its member is not known yet on a walk route: the session binds the walk to it.
                    issued_for: sealed_resource(&t.identity).map(Box::from),
                    identity: Some(t.identity),
                    ticket_record: t.record.filter(|r| !r.is_empty()),
                }),
                Err(denied) => Err(ticket_refusal(route, denied, refusals)),
            }
        }
        SIGNED_INGRESS => {
            if creds.signed == Some(true) {
                Ok(admitted(None))
            } else {
                Err(refusals.for_core(route, R_BAD_CREDENTIAL))
            }
        }
        OPERATOR => {
            if !creds.operator {
                return Err(refusals.for_core(route, R_POLICY));
            }
            match &creds.principal {
                Principal::Verified(subject) => {
                    Ok(admitted(Some(Identity::of_subject(subject.as_str()))))
                }
                _ => Ok(admitted(None)),
            }
        }
        // An empty or unknown set cannot come out of `effective_classes`.
        _ => Err(refusals.for_core(route, R_POLICY)),
    }
}

/// Core's own rendering of a refusal: the status, its text as `text/plain`, and the end.
#[must_use]
pub fn plain_refusal(refusal: &ClientRefusal) -> Vec<ToClient> {
    crate::cold::plain_refusal_items(refusal)
}

/// Core's answer to a session on a route that opens no unit that ended with neither a head nor a refusal (a plane
/// FORWARD there has no unit and no upstream to walk and ends `NotDriven`): the request failed (502 `F_INTERNAL`), as a
/// session that fails before its request is admitted is refused (`PortDriver::serve`), never an empty 502.
#[cold]
#[must_use]
pub fn headless_refusal() -> ClientRefusal {
    ClientRefusal {
        status: 502,
        code: busbar_plugin_sdk::fail::failed::F_INTERNAL,
        text: std::borrow::Cow::Borrowed("the request failed"),
    }
}

/// The client items of [`headless_refusal`]: the plane's rendering of it in the route's wire format
/// (`PortDriver::render_refusal_now`), or core's own [`plain_refusal`] when the plane did not render one with a head.
#[cold]
#[must_use]
pub fn headless_items(
    rendered: Result<Vec<ToClient>, crate::plane_driver::port::ServeError>,
    refusal: &ClientRefusal,
) -> Vec<ToClient> {
    match rendered {
        Ok(items)
            if items
                .iter()
                .any(|item| matches!(item, ToClient::Head { .. })) =>
        {
            items
        }
        _ => plain_refusal(refusal),
    }
}

/// The client items of a refusal: the plane renders it in its own protocol (`render(RENDER_REFUSAL)`, arg = one
/// REFUSAL record); when it cannot (it failed, broke the answer's shape, or the record would not encode), core's
/// own [`plain_refusal`] is used.
pub fn refuse<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    refusal: &ClientRefusal,
    effects: &dyn Effects,
) -> Vec<ToClient> {
    refuse_request(calls, req, &[], refusal, effects)
}

/// [`refuse`] for a request whose session the plane opened: after the REFUSAL record core lends one
/// BODY record, the request body exactly as the plane's `request` was handed it (never a head field,
/// so never a credential carrier), so a protocol that answers in the request's own terms renders the
/// refusal as the answer to that request (a JSON-RPC error echoes the request's id, JSON-RPC 2.0
/// section 5). A plane that reads only the REFUSAL finds it by its tag, as before; an empty body
/// lends nothing.
pub fn refuse_request<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    refusal: &ClientRefusal,
    effects: &dyn Effects,
) -> Vec<ToClient> {
    rendered(calls, req, body, refusal, effects).unwrap_or_else(|| plain_refusal(refusal))
}

/// The plane's own rendering of a refusal (`render(RENDER_REFUSAL)`, arg = one REFUSAL record); `None` when it
/// cannot render it (it failed, broke the answer's shape, answered nothing, or the record would not encode), so the
/// caller chooses core's own answer.
pub fn rendered_refusal<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    refusal: &ClientRefusal,
    effects: &dyn Effects,
) -> Option<Vec<ToClient>> {
    rendered(calls, req, &[], refusal, effects)
}

/// [`rendered_refusal`], the request's `body` lent after the REFUSAL when it is not empty
/// ([`refuse_request`]).
fn rendered<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    refusal: &ClientRefusal,
    effects: &dyn Effects,
) -> Option<Vec<ToClient>> {
    let mut arg = Reply::new();
    encode_refusal(&mut arg, refusal.status, refusal.code, &refusal.text).ok()?;
    use busbar_plugin_sdk::records::{record_size, Fixed, Writer};
    let encoded;
    let input = if body.is_empty()
        || Writer::put(&mut arg, busbar_plugin_sdk::plane::tag::BODY, body).is_ok()
    {
        arg.as_bytes()
    } else {
        let request = effects.render_request()?;
        // Reply caps plugin-owned output. A render argument is host input and may span the
        // admitted body. Fund the complete contiguous record sequence before allocating it.
        let prefix = arg.as_bytes().len();
        let size = prefix.checked_add(record_size(body.len())?)?;
        let mut storage = crate::limits::output::OutputBuffer::with_capacity(request, size).ok()?;
        let bytes = storage.read_loan().ok()?;
        bytes[..prefix].copy_from_slice(arg.as_bytes());
        Writer::put(
            &mut Fixed::new(&mut bytes[prefix..]),
            busbar_plugin_sdk::plane::tag::BODY,
            body,
        )
        .ok()?;
        encoded = storage;
        encoded.as_ref()
    };
    match render(calls, req, RENDER_REFUSAL, input, effects) {
        Ok(items) if !items.is_empty() => Some(items),
        Ok(_) => None,
        Err(error) => {
            tracing::warn!(
                ?error,
                status = refusal.status,
                code = refusal.code,
                "a plane could not render a refusal; core's answer is used"
            );
            None
        }
    }
}

/// `render(RENDER_CATALOG)` for a ROUTE_CATALOG route: arg = one catalog record per member of the route's walk kind
/// the caller is granted; the plane renders the list in its own protocol.
pub fn catalog<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    members: &[&str],
    effects: &dyn Effects,
) -> Result<Vec<ToClient>, SessionError> {
    let mut arg = Reply::new();
    busbar_ports::codec::plane::encode_catalog(&mut arg, members)
        .map_err(|_| SessionError::Encode)?;
    render(
        calls,
        req,
        busbar_plugin_sdk::plane::RENDER_CATALOG,
        arg.as_bytes(),
        effects,
    )
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_auth_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/refuse_request_tests.rs"]
mod refuse_request_tests;
