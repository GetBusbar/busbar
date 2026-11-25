// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use busbar_contract::kinds::SecretRef;
use busbar_contract::secure::SecureString;

use crate::auth::native_data::DataRefused;
use crate::core_routes::CoreRouter;

/// The owner's state, opaque to core: core carries it and hands it back, and never looks inside.
pub type IssuerHandle = Arc<dyn Any + Send + Sync>;

/// Everything the owner is built from on a boot or a reload. Building never fails for a missing
/// precondition: the owner answers with a handle that serves nothing until its preconditions hold.
/// It fails for what the operator wrote and the owner cannot serve (a settings block that cannot be
/// built, a reload it cannot apply): the refusal names the key, and boot or the apply is refused.
pub struct IssuerBuild {
    /// The optional settings block, exactly as the operator wrote it. Core reads no key in it;
    /// it was accepted by [`IssuerSeam::check`] before it got here.
    pub block: Option<busbar_contract::yaml::Value>,
    /// The secret references [`IssuerSeam::check`] listed, resolved: `(reference, value)`.
    pub secrets: Vec<(String, SecureString)>,
    /// The deployment's own public origin (`public_url`), the owner's only identity. Absent: no
    /// identity, so nothing is issued.
    pub public_url: Option<String>,
    /// The route audiences the operator WROTE. They are not yet the resources a grant may name:
    /// those are settled once, after the route owners have opened and settled theirs
    /// ([`IssuerSeam::settle`]).
    pub resources: Vec<String>,
    /// The handle of the previous generation, for the owner to carry its state over a reload.
    pub prior: Option<IssuerHandle>,
    /// The core store, when one is open.
    pub store: Option<Arc<crate::persistence::facade::CoreStore>>,
    /// The admin listener's origin ([`admin_origin`]), or why core cannot know it. The owner decides
    /// what an unknown origin means for the flows that need an approval page.
    pub admin_origin: Result<String, String>,
    /// Core's at-rest keys, when it holds them (derived from `auth.signing_key`): the owner seals
    /// any key it generates under them before it keeps it. Absent: nothing generated is kept.
    pub custody: Option<Arc<crate::governance::at_rest::AtRestKeys>>,
}

type IssuerBuildFn =
    fn(IssuerBuild) -> Pin<Box<dyn Future<Output = Result<IssuerHandle, String>> + Send>>;

type IssuerSettleFn =
    fn(&IssuerHandle, Vec<String>) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

type IssuerRewrapFn = fn(
    Arc<crate::persistence::facade::CoreStore>,
    Arc<crate::governance::at_rest::AtRestKeys>,
) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send>>;

type IssuerCheckFn = fn(&busbar_contract::yaml::Value) -> Result<Vec<(String, SecretRef)>, String>;

/// One credential presentation, lent for the length of its judgement: the request's method, the
/// URL it was received at (public origin and path as received, no query, no fragment) and the
/// credential-bearing header fields as presented (lowercase name, value), all borrowed from the
/// request. No copy of a credential is made to judge it.
#[derive(Clone, Copy)]
pub struct Presentation<'a> {
    pub method: &'a str,
    pub url: &'a str,
    pub fields: &'a [(&'a str, &'a str)],
}

/// The facts the owner asserts about a credential it issued and still holds live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    /// Who the grant was issued to; `None` for a client-only grant, which acts for the client
    /// itself (RFC 9068 section 2.2 `sub`). Read it through [`Issued::subject`].
    pub subject: Option<String>,
    /// The client that obtained the grant (an opaque reference).
    pub client: String,
    /// The scopes the grant carries; core maps them through role bindings like any asserted role.
    pub scopes: Vec<String>,
    /// The audience the grant names. Core admits it only where it equals the route's audience.
    pub audience: String,
    /// The grant is sender-constrained and the presentation proved possession of its key.
    pub bound: bool,
    /// When the grant stops being live, in Unix seconds.
    pub live_until_s: u64,
}

impl Issued {
    /// Who the grant acts for: its subject, or the client for a client-only grant.
    pub fn subject(&self) -> &str {
        self.subject.as_deref().unwrap_or(&self.client)
    }
}

/// The owner's one answer about a [`Presentation`]. Only `Live` is ever an admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssuerVerdict {
    /// Not a credential this deployment issued: it goes on down the chain as any other.
    NotMine,
    /// Issued here, held, unexpired, and every constraint it carries was met by this presentation.
    Live(Issued),
    /// Issued here and not admissible: revoked, expired, never held, or a constraint it carries was
    /// not met (a sender-constrained grant presented without its proof is dead).
    Dead,
    /// The owner's store could not answer. Never an admission.
    Unavailable,
}

type IssuerJudgeFn = for<'a> fn(
    &'a IssuerHandle,
    Presentation<'a>,
) -> Pin<Box<dyn Future<Output = IssuerVerdict> + Send + 'a>>;

/// A head's sender constraint, as the owner reads it ([`IssuerSeam::constraint`]): every value is
/// lent from the head it was read from (`'h`); nothing is copied to read it.
#[derive(PartialEq, Eq)]
pub enum Constraint<'h> {
    /// No presentation that proves possession of a key, and no key-bound credential on any
    /// carrier the route reads: the head goes on as it always did.
    Unbound,
    /// The head's one credential is a proof-of-possession presentation with its one proof:
    /// `authorization` the `Authorization` line as presented, `token` the credential in it, `proof`
    /// the value of the owner's proof field ([`IssuerSeam::proof_field`]).
    Proof {
        authorization: &'h str,
        token: &'h str,
        proof: &'h str,
    },
    /// A presentation that can never be admitted, refused before any proof is judged.
    Refused(ConstraintRefusal),
}

impl std::fmt::Debug for Constraint<'_> {
    /// The variant and the refusal reason only: a credential and its proof are never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unbound => f.write_str("Unbound"),
            Self::Proof { .. } => f.debug_struct("Proof").finish_non_exhaustive(),
            Self::Refused(reason) => f.debug_tuple("Refused").field(reason).finish(),
        }
    }
}

/// Why the owner refused a head's sender-constrained presentation before any proof was judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstraintRefusal {
    /// A key-bound credential presented as a bearer, on some occurrence of some carrier.
    BoundBearer,
    /// A proof-of-possession presentation that is not the head's one credential: a second
    /// `authorization` line, a credential on another carrier the route reads, or no token.
    NotOneCredential,
    /// A proof-of-possession presentation with no proof field, more than one, or one that is not
    /// text.
    NotOneProof,
}

impl ConstraintRefusal {
    /// The reason as it is recorded (BUSBAR-4032); never told to the caller.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BoundBearer => "bound_bearer",
            Self::NotOneCredential => "not_one_credential",
            Self::NotOneProof => "not_one_proof",
        }
    }
}

/// What a caller is told when its sender-constrained presentation is refused ([`IssuerSeam::constraint_texts`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConstraintTexts {
    /// A proof-of-possession presentation whose proof is missing, duplicated or did not verify.
    pub proof_failed: &'static str,
    /// A key-bound credential presented as a bearer where a proof could be judged: present it
    /// with its proof.
    pub bound_bearer: &'static str,
    /// A key-bound credential, or a proof-of-possession presentation, where no proof can be
    /// judged (this deployment issues nothing): present an unbound credential.
    pub unverifiable: &'static str,
}

/// The owner's reading of one head: its fields as received (name, value), whether the route
/// reads a credential from a named field (`authorization` is always read), and where the owner
/// states each line's verdict ([`LineVerdict`]).
type ConstraintFn = for<'i, 'h> fn(
    &'i mut dyn Iterator<Item = (&'h str, &'h [u8])>,
    &'i dyn Fn(&str) -> bool,
    &'i mut dyn FnMut(LineVerdict),
) -> Constraint<'h>;

/// The owner's verdict on one line of a head it read ([`IssuerSeam::constraint`]): the line at
/// `at` (its position in the fields the owner was given, from 0) presents a token as a bearer (an
/// `authorization` line of the `Bearer` scheme, or a text value of a carrier the route reads),
/// and `bound` says whether that token is bound to a key. The owner states one for EVERY such
/// line, in the same reading that answers the head's [`Constraint`]: that is core's only
/// question about the line (CRED-ONCE designer ruling, 2026-11-24: one function, one call, so the
/// head's constraint and its lines' bindings cannot drift apart). A line core reads as a token
/// that has no verdict is refused (`native_data` bound-carrier scan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineVerdict {
    pub at: usize,
    pub bound: bool,
}

/// What the owner of core-issued credentials gives core, once, at the composition root.
pub struct IssuerSeam {
    /// The owner's raw user-input schema for its optional settings block.
    pub input_schema: fn() -> busbar_contract::json::Value,

    /// Accept or refuse the optional settings block, listing the secret references it holds.
    pub check: IssuerCheckFn,

    /// Build one generation ([`IssuerBuild`]): a handle, or why what was written cannot be served,
    /// naming the key. A refusal refuses boot or the apply; it is never a dormant handle.
    pub build: IssuerBuildFn,

    /// Settle a built generation, exactly once, with its protected resources: the route audiences
    /// written AND settled by the instances that serve HTTP routes, known only after the
    /// route owners opened. Until it is settled a generation fails closed: it issues nothing and admits
    /// nothing; it may publish its identity and key set (metadata, JWKS), which a token verifier
    /// opened before the route owners read. A second settlement naming other resources is refused; one naming the same is a
    /// no-op. A refusal refuses boot or the apply.
    pub settle: IssuerSettleFn,

    /// The owner's public routes on the data listener. Mounted at fixed paths on every boot; each
    /// handler reads the current generation's handle and answers as no route while it serves nothing.
    pub mount: fn(CoreRouter) -> CoreRouter,

    /// The operator approval pages, mounted on the ADMIN listener at fixed paths on every boot;
    /// each handler reads the current generation's handle.
    pub mount_operator: fn(CoreRouter) -> CoreRouter,

    /// The one question core asks: whose is this credential, and is it live ([`IssuerVerdict`]).
    pub judge: IssuerJudgeFn,

    /// The `WWW-Authenticate` text of a 401 on a route bound to `audience` (the route's resource)
    /// whose chain admits core-issued credentials: it tells a client where it learns how to obtain
    /// a credential for that resource. `None`: the owner names nothing for it.
    pub challenge: fn(&str) -> Option<String>,

    /// Whether `path`, one of the owner's own public routes, is no route in the generation whose
    /// handle is given (`None`: the generation built no handle): a dormant owner's every path, and
    /// a path the owner serves only under a posture that is off. Such a request is bound as no
    /// route at all ([`no_route`]), so it is answered exactly as an unknown path is and a caller
    /// learns nothing of which paths are the issuer's. `false` for a path that is not the owner's.
    pub no_route: fn(Option<&IssuerHandle>, &str) -> bool,

    /// Whether an audience is one of the protected resources the generation whose handle is given
    /// was settled with (`None`: the generation built no handle). Asked only by the delegate
    /// surface's verifier (`AudienceRule::Protected`): a token bound to one of them may mint or
    /// revoke a delegate there. Unsettled: none is.
    pub protects: fn(Option<&IssuerHandle>, &str) -> bool,
    /// Read a head's sender constraint ([`Constraint`]), before any verifier and before any proof
    /// is judged: every occurrence of every carrier the route reads, never a decoy first one. In
    /// the same reading, state each bearer line's [`LineVerdict`]: core asks nothing more of a line.
    pub constraint: ConstraintFn,

    /// Whether a credential presented as a bearer is bound to a key, so that only a proof of
    /// possession may present it. It only ever refuses: it reads an unverified credential. Asked by
    /// the header-map door (`auth::sender`); a native route takes each line's verdict from
    /// [`Self::constraint`] and never asks this as well.
    pub bound: fn(&str) -> bool,

    /// The `Authorization` scheme of a proof-of-possession presentation, as the owner names it.
    pub proof_scheme: &'static str,

    /// The (lowercase) name of the head field a proof of possession is carried in. Once a proof
    /// is judged it is spent: no chain member and nothing downstream of the gate is lent that field.
    pub proof_field: &'static str,

    /// What a caller is told when its sender-constrained presentation is refused, in the owner's
    /// words: the owner names its scheme and its proof; core names neither.
    pub constraint_texts: ConstraintTexts,

    /// Whether the generation holding `handle` serves as an authorization server: settled and
    /// issuing. A dormant or unsettled generation verifies no proof of possession.
    pub serves: fn(&IssuerHandle) -> bool,

    /// The owner's step of the at-rest re-wrap pass (Designer 2A-sec-A 16:17 B1): the state it keeps
    /// sealed under core's at-rest key (the issuer's kept signing key) and that opens only under the
    /// previous key is re-sealed under the current one. `Ok(true)`: re-sealed now; `Ok(false)`: nothing
    /// rests on the previous key; `Err`: still pending, so the pass is not complete and the previous
    /// key may not be dropped yet.
    pub rewrap: IssuerRewrapFn,
}

static SEAM: OnceLock<IssuerSeam> = OnceLock::new();

pub fn install(seam: IssuerSeam) {
    assert!(
        SEAM.set(seam).is_ok(),
        "issuer::seam::install called twice: there is one composition root, and it registers once"
    );
}

pub fn seam() -> Option<&'static IssuerSeam> {
    SEAM.get()
}

/// The installed owner's step of the at-rest re-wrap pass ([`IssuerSeam::rewrap`]) over `store` under
/// `keys`. `Ok(false)` when this build links no owner: it keeps nothing sealed.
pub async fn rewrap(
    store: Arc<crate::persistence::facade::CoreStore>,
    keys: Arc<crate::governance::at_rest::AtRestKeys>,
) -> Result<bool, String> {
    match SEAM.get() {
        Some(seam) => (seam.rewrap)(store, keys).await,
        None => Ok(false),
    }
}

/// Settle the generation `handle` with its protected resources ([`IssuerSeam::settle`]). Nothing to
/// settle when this build links no owner or built no handle.
pub async fn settle(handle: Option<&IssuerHandle>, resources: Vec<String>) -> Result<(), String> {
    match (SEAM.get(), handle) {
        (Some(seam), Some(handle)) => (seam.settle)(handle, resources).await,
        _ => Ok(()),
    }
}

/// Whether `audience` is one of the protected resources of the generation `handle` settled
/// ([`IssuerSeam::protects`]). `false` when this build links no owner: nothing is protected.
pub fn protects(handle: Option<&IssuerHandle>, audience: &str) -> bool {
    SEAM.get()
        .is_some_and(|seam| (seam.protects)(handle, audience))
}

/// The installed owner's raw user-input grammar, absent when this build links no owner.
pub fn input_schema() -> Option<busbar_contract::json::Value> {
    SEAM.get().map(|owner| (owner.input_schema)())
}

/// Mount the owner's public routes on a data router, when this build links an owner.
pub fn mount(router: CoreRouter) -> CoreRouter {
    match SEAM.get() {
        Some(seam) => (seam.mount)(router),
        None => router,
    }
}

/// The exact paths the installed owner's public routes take on the data listener, read from what
/// [`IssuerSeam::mount`] actually mounts (so the reservation can never disagree with the mount).
/// Every one is core's on every boot, dormant or serving: a driver-declared route on one of them is
/// refused (the port-route planner), whatever its method. Empty when this build links no owner.
pub fn public_paths() -> Vec<String> {
    let Some(seam) = SEAM.get() else {
        return Vec::new();
    };
    let (_, table) = (seam.mount)(CoreRouter::new()).into_parts();
    let mut paths: Vec<String> = table
        .routes()
        .iter()
        .map(|route| route.path.clone())
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

/// Whether a request matched to the owner's public route at `path` is bound as no route in the
/// generation holding `handle` ([`IssuerSeam::no_route`]). A build that links no owner mounts no
/// such route, so nothing is.
pub fn no_route(handle: Option<&IssuerHandle>, path: &str) -> bool {
    SEAM.get().is_some_and(|seam| (seam.no_route)(handle, path))
}

/// Mount the operator approval pages on an ADMIN router, when this build links an owner.
pub fn mount_operator(router: CoreRouter) -> CoreRouter {
    match SEAM.get() {
        Some(seam) => (seam.mount_operator)(router),
        None => router,
    }
}

/// Ask the owner about one presentation. A build that links no owner issued nothing, so every
/// credential is `NotMine`.
pub async fn judge(handle: &IssuerHandle, presentation: Presentation<'_>) -> IssuerVerdict {
    match SEAM.get() {
        Some(seam) => (seam.judge)(handle, presentation).await,
        None => IssuerVerdict::NotMine,
    }
}

/// Read a head's sender constraint through the owner ([`IssuerSeam::constraint`]), and each
/// bearer line's [`LineVerdict`] into `verdict`. The reading is the installed owner's, or, in a
/// build that links none, the no-owner reading ([`NO_OWNER_CONSTRAINT`]): one call either way, so
/// a caller has one path and never branches on whether an owner is linked.
pub fn constraint<'h>(
    headers: impl Iterator<Item = (&'h str, &'h [u8])>,
    reads: impl Fn(&str) -> bool,
    mut verdict: impl FnMut(LineVerdict),
) -> Constraint<'h> {
    let read: ConstraintFn = SEAM
        .get()
        .map_or(NO_OWNER_CONSTRAINT, |seam| seam.constraint);
    let mut headers = headers;
    read(&mut headers, &reads, &mut verdict)
}

/// The sender-constraint reading of a build that links no owner of core-issued credentials: it
/// names no sender constraint and binds nothing, so every head is `Unbound` and every line it is
/// given is stated unbound. The shipped composition root always installs its owner
/// (`busbar-core-oauth2`), so this answers only a build or a test that installs none.
pub const NO_OWNER_CONSTRAINT: ConstraintFn = no_owner_constraint;

fn no_owner_constraint<'h>(
    headers: &mut dyn Iterator<Item = (&'h str, &'h [u8])>,
    _reads: &dyn Fn(&str) -> bool,
    verdict: &mut dyn FnMut(LineVerdict),
) -> Constraint<'h> {
    for (at, _) in headers.enumerate() {
        verdict(LineVerdict { at, bound: false });
    }
    Constraint::Unbound
}

/// Whether a credential presented as a bearer is bound to a key ([`IssuerSeam::bound`]). A build
/// that links no owner binds nothing.
pub fn bound(token: &str) -> bool {
    SEAM.get().is_some_and(|seam| (seam.bound)(token))
}

/// The scheme of a proof-of-possession presentation ([`IssuerSeam::proof_scheme`]), absent when
/// this build links no owner.
pub fn proof_scheme() -> Option<&'static str> {
    SEAM.get().map(|seam| seam.proof_scheme)
}

/// The head field a proof of possession is carried in ([`IssuerSeam::proof_field`]), absent when
/// this build links no owner.
pub fn proof_field() -> Option<&'static str> {
    SEAM.get().map(|seam| seam.proof_field)
}

/// What a caller is told when its sender-constrained presentation is refused
/// ([`IssuerSeam::constraint_texts`]), absent when this build links no owner (it refuses none).
pub fn constraint_texts() -> Option<&'static ConstraintTexts> {
    SEAM.get().map(|seam| &seam.constraint_texts)
}

/// Whether the generation holding `handle` serves as an authorization server
/// ([`IssuerSeam::serves`]). The owner builds a handle on every boot, dormant or serving, so a
/// handle alone says nothing: a build that links no owner, or a generation that built none, serves
/// nothing.
pub fn serves(handle: Option<&IssuerHandle>) -> bool {
    match (SEAM.get(), handle) {
        (Some(seam), Some(handle)) => (seam.serves)(handle),
        _ => false,
    }
}

/// The challenge of a 401 on a route bound to `audience` whose chain admits core-issued
/// credentials, as the owner renders it ([`IssuerSeam::challenge`]). `None` where nothing is
/// issued for the route: this build links no owner, the deployment has no `public_url` (no
/// identity), or the route is bound to no audience (every credential core issues names one). A
/// text that is not a header value is never written: the route keeps its other challenge.
pub fn challenge(public_url: Option<&str>, audience: Option<&str>) -> Option<Box<str>> {
    let owner = SEAM.get()?;
    public_url?;
    let text = (owner.challenge)(audience?)?;
    (!text.is_empty()
        && text
            .bytes()
            .all(|b| b == b' ' || b == b'\t' || b.is_ascii_graphic()))
    .then(|| text.into_boxed_str())
}

/// What a verdict means to admission: `Ok(Some(..))` a live credential this deployment issued;
/// `Ok(None)` not this deployment's (the chain judges it as any other); a dead one is the one 401;
/// an owner that cannot answer is 503, never an admission.
pub fn admission_of(verdict: IssuerVerdict) -> Result<Option<Issued>, DataRefused> {
    match verdict {
        IssuerVerdict::NotMine => Ok(None),
        IssuerVerdict::Live(issued) => Ok(Some(issued)),
        IssuerVerdict::Dead => Err(DataRefused::Credential),
        IssuerVerdict::Unavailable => Err(DataRefused::Unavailable),
    }
}

/// The admin listener's origin, as the operator's browser reaches it: `http(s)://{admin_listen}`,
/// `https` exactly when `admin_tls` is set. The operator approval pages live there.
///
/// Derived ONLY from a literal loopback `admin_listen` with a port (`127.0.0.1:8081`, `[::1]:8081`;
/// a name, `localhost` too, is resolved at bind time, so it is not one): that address is reached on the host, over `ssh -L` or over `kubectl port-forward`,
/// all of which keep host and port, so the derived origin is exactly what the browser uses. Any other
/// bind (a wildcard, a LAN address, a name behind NAT, an ingress or a mesh) gives no address busbar
/// can know, so it is an error rather than a guess. The error goes to the owner, which decides what
/// it means; it is not a configuration error.
pub fn admin_origin(admin_listen: &str, admin_tls: bool) -> Result<String, String> {
    let refuse = || {
        format!(
            "admin_listen `{admin_listen}` is not a loopback address with a port. The issuer of \
             core credentials serves its operator approval pages on the admin listener and \
             publishes its address; busbar can only know that address when admin_listen is \
             loopback. Bind admin_listen to 127.0.0.1 with a port (for example `127.0.0.1:8081`) \
             and reach it with ssh -L or kubectl port-forward."
        )
    };
    let (host, port) = admin_listen.rsplit_once(':').ok_or_else(refuse)?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(refuse)?;
    let loopback = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback()),
    };
    if !loopback || !crate::config::bind_is_loopback(admin_listen) {
        return Err(refuse());
    }
    let scheme = if admin_tls { "https" } else { "http" };
    Ok(format!("{scheme}://{host}:{port}"))
}
