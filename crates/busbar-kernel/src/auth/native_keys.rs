// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine's own credentials on the native path: a token core signed (`bbk_`) and a credential
//! core's issuer issued.
//!
//! **A core-signed token** is judged by the data chain's built-in member `keys`, and by nothing
//! else: no plugin instance is ever handed one. It is admitted on a route only when
//!
//! 1. the route's chain names `keys` (the operator chain never does, so the admin listener never
//!    judges one);
//! 2. the head presents exactly one, and no other credential on a carrier the route reads;
//! 3. it verifies under this engine's own signing key, is unexpired, and its audience claim is
//!    the route's audience EXACTLY: the plane's `canonical_uri` (RFC 8707) on an audience-bound
//!    plane, and no audience at all on a route bound to none
//!    (`GovState::verify_token_authority`, the verification 1.5.5's `keys` arm ran);
//! 4. its key stands: not revoked, not held, not expired, enabled, not rotated since the mint;
//! 5. at the publication gate all of 3 and 4 still hold ([`CoreKey::standing`]);
//! 6. its key holds a grant of a kind the route's record names ([`holds_record_scope`]), on every
//!    route and whoever minted the credential; the exact names are judged where they always were
//!    (the request walk and the plane's selection).
//!
//! No proof of possession is asked: a core-signed token carries no confirmation claim, and 1.5.5
//! asked none.
//!
//! **A credential core's issuer issued** is judged by core alone, through the same member `keys`,
//! and is never handed to a plugin instance ([`issued`], [`admit_issued`]). The issuer is asked
//! whose each bearer is (`issuer::seam::judge`; a proof-of-possession presentation's proof is proven by the same
//! question, `native_sender`): not its own, the chain's other members judge the head unchanged;
//! dead (revoked, expired, never held, a constraint unmet), the one 401; unable to answer, 503;
//! live, it is admitted only where the chain names `keys` and the grant names exactly the route's
//! audience. Its subject is the one the issuer names, attributed to the reserved provider
//! the issuer name (`native_chain::ISSUED`); its scopes are the roles it asserts there, granted through
//! `auth.role_bindings.<issuer>.<scope>` exactly as a provider's roles are. A scope nothing binds
//! confers nothing.

use std::sync::Arc;

use busbar_contract::records::VirtualKey;

use super::native_chain::NativeChain;
use super::native_data::DataRefused;
use super::route_record::RouteRecord;
use crate::governance::current_credential::{CurrentCredentialRefusal, VerifiedKeyAuthority};
use crate::governance::delegate_token::is_core_signed;
use crate::governance::signing::AudienceRule;
use crate::governance::GovState;
use crate::inbound::request_snapshot::ChargedRequestSnapshot;
use crate::issuer::seam::Issued;
use crate::state::App;

/// A core-signed token that verified on a route, and the audience it was verified against. Made
/// only by [`admit_for`]; holds the signature's evidence, never the token.
pub struct CoreKey {
    authority: VerifiedKeyAuthority,
    audience: Option<Arc<str>>,
}

impl std::fmt::Debug for CoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreKey")
            .field("subject", &self.subject())
            .field("audience", &self.audience)
            .finish()
    }
}

impl CoreKey {
    /// A core-signed token the admin chain's built-in `keys` position verified
    /// (`off_path::auth::chain::admin_keys_arm`): verified for no audience, as an admin key is
    /// minted for none. Only that position makes one, and only for a key holding an `admin` grant.
    pub(crate) fn admin(authority: VerifiedKeyAuthority) -> Self {
        Self {
            authority,
            audience: None,
        }
    }

    /// The delegate tail the unit's audit record seals, when the token is a delegated `bbd_`
    /// token (A2 v2 section 9); `None` for a stored key's token.
    pub(crate) fn delegate_facts(&self) -> Option<busbar_kernel_audit::DelegateFacts> {
        self.authority
            .delegate()
            .map(crate::governance::delegate_token::DelegateClaims::audit_facts)
    }

    /// The key's stable id: the subject the request is served as.
    pub fn subject(&self) -> &str {
        &self.authority.original_key().id
    }

    /// The key as it stood when its token verified.
    pub(crate) fn key(&self) -> &Arc<VirtualKey> {
        self.authority.original_key()
    }

    /// The token's expiry (`exp`, Unix seconds).
    pub(crate) fn expires_at(&self) -> u64 {
        self.authority.expires_at()
    }

    /// Whether the token is a delegated `bbd_` token: its key is an effective key over the
    /// root's row, and no further authority (a ticket) is derived from it.
    pub(crate) fn delegated(&self) -> bool {
        self.authority.delegate_claims().is_some()
    }

    /// The verified credential, as the delegate surface hands it to the mint and revoke services.
    pub(crate) fn authority(&self) -> &VerifiedKeyAuthority {
        &self.authority
    }

    /// The delegate's claims, when the token is a delegated `bbd_` token.
    pub(crate) fn delegate(&self) -> Option<&crate::governance::delegate_token::DelegateClaims> {
        self.authority.delegate()
    }

    /// The delegate claims a `bbd_` token was verified with, shared (not copied) with the units
    /// it admits; `None` for a stored key's own token.
    pub(crate) fn delegate_claims(
        &self,
    ) -> Option<&Arc<crate::governance::delegate_token::DelegateClaims>> {
        self.authority.delegate_claims()
    }

    /// The key as it stands now, re-judged with no verifier call: the token unexpired, its
    /// audience still the route's, its signer still this engine's, the key not revoked, not held,
    /// not expired, not rotated and not deleted. Disabled is a verified caller whose key the
    /// operator switched off (403); every other refusal is the one 401.
    pub(crate) fn standing(
        &self,
        gov: Option<&GovState>,
        now: u64,
    ) -> Result<Arc<VirtualKey>, DataRefused> {
        let gov = gov.ok_or(DataRefused::Policy)?;
        self.authority
            .current_key(gov, now, self.audience.as_deref())
            .map_err(|refused| match refused {
                CurrentCredentialRefusal::DisabledKey => DataRefused::Disabled,
                // Verified under one governance and judged under another: the engine's own
                // fault, never an answer about the credential.
                CurrentCredentialRefusal::ForeignAuthority => DataRefused::Binding,
                CurrentCredentialRefusal::SigningUnavailable
                | CurrentCredentialRefusal::Expired
                | CurrentCredentialRefusal::AudienceMismatch
                | CurrentCredentialRefusal::UntrustedSigner
                | CurrentCredentialRefusal::Revoked
                | CurrentCredentialRefusal::SubjectHeld
                | CurrentCredentialRefusal::MissingKey
                | CurrentCredentialRefusal::KeyExpired
                | CurrentCredentialRefusal::RotatedKey
                | CurrentCredentialRefusal::DeletedKey => DataRefused::Policy,
            })
    }

    /// [`Self::standing`] under the generation the gate admitted.
    pub(crate) fn standing_in(&self, app: &App, now: u64) -> Result<Arc<VirtualKey>, DataRefused> {
        self.standing(app.governance.as_deref(), now)
    }
}

/// The lines of one request's head its credential judges read, found by ONE walk of the head
/// (CRED-ONCE; 1.5.5 extracted the caller's credential once, `auth/mod.rs` `extract_client_token`):
/// every `authorization` line, every header the route's chain reads (D_CARRIER), and every proof
/// field (`issuer::seam::proof_field`), in head order, each occurrence its own line. Each judge
/// keeps its own rule for every line (a line that is not text, an empty line, a scheme it does not
/// read): only the walk is shared, never a judgement. Holds the head it was read from; a head
/// restated after a proven presentation (`native_sender::as_bearer`) is read again, never judged
/// by these lines. The open relay reads no credential, so no line is kept for it.
///
/// Lifetime (designer condition 3): the lines are ranges into the head's own wiping storage (the
/// snapshot's `SecureVec` header block, itself copied from the native head's wiping
/// `inbound::Fields`), held with the owning `Arc` for the judgement and its awaits and dropped by
/// every caller before the chain prepares (`drop(head)`). No value is copied out: [`issued`] lends
/// its bearers from here where it used to copy each into a `SecureString`. The `Arc` is a second
/// reference to the snapshot the request already holds, so no head byte lives past the request:
/// the longest holder stays the request's own snapshot.
///
/// Charge (designer condition 2): one line record per head line, no larger than the ABI `Pair`
/// each `with_auth_input` view charged per line, reserved before any judge reads a line or decodes
/// a token. A request that cannot pay is refused `DataRefused::Capacity` (the reason every view
/// gave, so the same outcome per caller: no refusal-table row, the data route ends the request
/// unanswered, the unrouted judgement and the delegate surface answer 503), before any decode.
pub(crate) struct HeadCredentials {
    // Declaration order: the lines retire before their credit.
    lines: Vec<HeadLine>,
    _credit: Option<crate::limits::process_admission::ByteCredit>,
    snapshot: Arc<ChargedRequestSnapshot>,
}

/// Where one kept line is in the head's header block, as (start, end) offsets: the block is
/// bounded by a request's `u32` byte budget, so `u32` offsets hold it.
struct HeadLine {
    name: (u32, u32),
    value: (u32, u32),
    authorization: bool,
    carrier: bool,
    /// The owner's verdict on this line ([`Verdict`]), stated once by its one reading of the head
    /// ([`HeadCredentials::ask_owner`]).
    verdict: std::sync::atomic::AtomicU8,
}

/// The owner's verdict on one kept line (`issuer::seam::LineVerdict`): whether the token it
/// presents as a bearer is bound to a key. `Unasked` until the owner's one reading states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The owner stated nothing for the line: never read as unbound (the bound-carrier scan
    /// refuses a token line in this state).
    Unasked,
    Unbound,
    Bound,
}

impl Verdict {
    fn of(stored: u8) -> Self {
        match stored {
            1 => Self::Unbound,
            2 => Self::Bound,
            _ => Self::Unasked,
        }
    }
    fn stored(self) -> u8 {
        match self {
            Self::Unasked => 0,
            Self::Unbound => 1,
            Self::Bound => 2,
        }
    }
}

// A kept line costs no more than the `Pair` each `with_auth_input` view charged per line.
const _: () = assert!(
    std::mem::size_of::<HeadLine>()
        <= std::mem::size_of::<busbar_plugin_abi::types::Pair<'static>>()
);

/// A range of the header block as kept offsets; `None` past `u32` (never, under a request budget).
fn span(range: std::ops::Range<usize>) -> Option<(u32, u32)> {
    Some((
        u32::try_from(range.start).ok()?,
        u32::try_from(range.end).ok()?,
    ))
}

/// Kept offsets back as a range of the header block.
fn at((start, end): (u32, u32)) -> std::ops::Range<usize> {
    start as usize..end as usize
}

/// One line of a head's credentials, lent from the head.
#[derive(Clone, Copy)]
pub(crate) struct CredentialLine<'h> {
    pub(crate) name: &'h str,
    pub(crate) value: &'h [u8],
    /// The line is `authorization`.
    pub(crate) authorization: bool,
    /// The line is another header the chain reads.
    pub(crate) carrier: bool,
    /// The owner's verdict on the line's token ([`HeadCredentials::ask_owner`]).
    pub(crate) verdict: Verdict,
}

impl HeadCredentials {
    /// Walk `snapshot`'s head once for `chain`. The kept lines are charged to the request, as
    /// each view of the head they replace was; a request that cannot pay is refused
    /// (`DataRefused::Capacity`).
    pub(crate) fn read(
        snapshot: Arc<ChargedRequestSnapshot>,
        chain: &NativeChain,
    ) -> Result<Self, DataRefused> {
        if chain.is_open() {
            return Ok(Self {
                lines: Vec::new(),
                _credit: None,
                snapshot,
            });
        }
        busbar_contract::work_count::tally(busbar_contract::work_count::Work::HeaderWalk);
        let spans = snapshot.header_spans();
        let count = spans.len();
        let extent = count
            .checked_mul(std::mem::size_of::<HeadLine>())
            .ok_or(DataRefused::Capacity)?;
        let credit = snapshot
            .request()
            .try_reserve_unreported(extent)
            .map_err(|_| DataRefused::Capacity)?;
        let mut lines = crate::fallible::vec_exact(count).map_err(|_| DataRefused::Capacity)?;
        let block = snapshot.header_block();
        let proof = crate::issuer::seam::proof_field();
        for (name, value) in spans {
            let text = std::str::from_utf8(&block[name.clone()])
                .expect("snapshot header name came from str");
            let authorization = text.eq_ignore_ascii_case("authorization");
            let carrier = !authorization && chain.reads_header(text);
            if authorization
                || carrier
                || proof.is_some_and(|field| text.eq_ignore_ascii_case(field))
            {
                lines.push(HeadLine {
                    name: span(name).ok_or(DataRefused::Capacity)?,
                    value: span(value).ok_or(DataRefused::Capacity)?,
                    authorization,
                    carrier,
                    verdict: std::sync::atomic::AtomicU8::new(Verdict::Unasked.stored()),
                });
            }
        }
        Ok(Self {
            lines,
            _credit: Some(credit),
            snapshot,
        })
    }

    /// The head these lines were read from.
    pub(crate) fn snapshot(&self) -> &Arc<ChargedRequestSnapshot> {
        &self.snapshot
    }

    /// The head these lines were read from, once no line of it is judged any more.
    pub(crate) fn into_snapshot(self) -> Arc<ChargedRequestSnapshot> {
        self.snapshot
    }

    /// Every kept line, proof fields included, as (name, value), in head order: what an
    /// owner's sender-constraint reading reads (`issuer::seam::constraint`).
    pub(crate) fn fields(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.lines().map(|line| (line.name, line.value))
    }

    /// The credential lines: `authorization` and the chain's carriers, in head order, every
    /// occurrence.
    pub(crate) fn credentials(&self) -> impl Iterator<Item = CredentialLine<'_>> {
        self.lines()
            .filter(|line| line.authorization || line.carrier)
    }

    /// Ask the owner of core-issued credentials ONCE about these lines (`issuer::seam::constraint`,
    /// over [`Self::fields`]): its answer is the head's sender constraint, and in the same reading
    /// it states each bearer line's verdict, kept on the line for the bound-carrier scan
    /// (`native_data`), which asks nothing more (CRED-ONCE designer ruling, 2026-11-24: one
    /// function, one call, nothing to keep in step). A build that links no owner binds nothing:
    /// every line is unbound and the head `Unbound`. Asked once per head read: by the sender
    /// constraint (`native_sender::judge`) or, where none is judged, by the delegate surface.
    pub(crate) fn ask_owner(
        &self,
        reads: impl Fn(&str) -> bool,
    ) -> crate::issuer::seam::Constraint<'_> {
        use std::sync::atomic::Ordering;
        if crate::issuer::seam::seam().is_none() {
            for line in &self.lines {
                line.verdict
                    .store(Verdict::Unbound.stored(), Ordering::Relaxed);
            }
            return crate::issuer::seam::Constraint::Unbound;
        }
        crate::issuer::seam::constraint(self.fields(), reads, |stated| {
            // A position past the lines the owner was given names no line: nothing is stated.
            if let Some(line) = self.lines.get(stated.at) {
                let verdict = if stated.bound {
                    Verdict::Bound
                } else {
                    Verdict::Unbound
                };
                // A line stated twice keeps the stricter verdict: bound is never undone.
                line.verdict.fetch_max(verdict.stored(), Ordering::Relaxed);
            }
        })
    }

    fn lines(&self) -> impl Iterator<Item = CredentialLine<'_>> {
        let block = self.snapshot.header_block();
        self.lines.iter().map(move |line| CredentialLine {
            name: std::str::from_utf8(&block[at(line.name)])
                .expect("snapshot header name came from str"),
            value: &block[at(line.value)],
            authorization: line.authorization,
            carrier: line.carrier,
            verdict: Verdict::of(line.verdict.load(std::sync::atomic::Ordering::Relaxed)),
        })
    }
}

/// What a head presents on the carriers a route reads, as far as core's own tokens go.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Presented<'h> {
    /// The first core-signed token found.
    core: Option<&'h str>,
    /// How many carrier lines hold a core-signed token.
    core_lines: usize,
    /// How many carrier lines hold anything else.
    other_lines: usize,
}

impl<'h> Presented<'h> {
    /// Read every occurrence of every carrier: `authorization` (as a bearer) and each header
    /// `reads` names (its whole value). A line that is not a carrier is not read.
    pub(crate) fn scan(
        fields: impl IntoIterator<Item = (&'h str, &'h [u8])>,
        reads: impl Fn(&str) -> bool,
    ) -> Self {
        let mut presented = Self::default();
        for (name, value) in fields {
            let authorization = name.eq_ignore_ascii_case("authorization");
            if !authorization && !reads(name) {
                continue;
            }
            let credential = std::str::from_utf8(value).ok().and_then(|value| {
                if !authorization {
                    return Some(value.trim());
                }
                let (scheme, token) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("Bearer").then(|| token.trim())
            });
            match credential {
                Some(token) if is_core_signed(token) => {
                    presented.core_lines += 1;
                    if presented.core.is_none() {
                        presented.core = Some(token);
                    }
                }
                // Another credential, another scheme, or bytes that are not text: not core's,
                // and beside a core token it makes the head ambiguous.
                _ => presented.other_lines += 1,
            }
        }
        presented
    }

    /// Whether any carrier line holds a core-signed token.
    #[cfg(test)]
    pub(crate) fn core_presented(&self) -> bool {
        self.core_lines != 0
    }
}

/// The built-in member `keys`, judging what a head presented. `Ok(None)`: no core token, so the
/// chain's other members judge the head. `Ok(Some)`: the one core token, verified for
/// `audience`. Every refusal is the one 401; the reason is logged by the verifier at debug and
/// never told to the caller.
#[cfg(test)]
pub(crate) fn admit(
    gov: Option<&GovState>,
    presented: &Presented<'_>,
    keys_member: bool,
    audience: Option<&str>,
    now: u64,
) -> Result<Option<CoreKey>, DataRefused> {
    admit_for(
        gov,
        presented,
        keys_member,
        AudienceRule::Exact(audience),
        now,
    )
}

/// The built-in member `keys` under an audience rule. The key re-judged at each later use carries the audience the
/// token was admitted for: the route's under `Exact`, the token's own under `Protected` (the
/// delegate surface, where the token's audience is one of the issuer's protected resources).
pub(crate) fn admit_for(
    gov: Option<&GovState>,
    presented: &Presented<'_>,
    keys_member: bool,
    rule: AudienceRule<'_>,
    now: u64,
) -> Result<Option<CoreKey>, DataRefused> {
    let Some(token) = presented.core else {
        return Ok(None);
    };
    // A chain that does not name `keys` never judges a core token, and no other member is
    // handed one. Two of them, or one beside another credential, is not one caller's credential.
    if !keys_member || presented.core_lines != 1 || presented.other_lines != 0 {
        return Err(DataRefused::Credential);
    }
    let authority = gov
        .and_then(|gov| gov.verify_token_authority_for(token, now, rule))
        .ok_or(DataRefused::Credential)?;
    let audience = match rule {
        AudienceRule::Exact(audience) => audience,
        AudienceRule::Protected(_) => authority.audience(),
    }
    .map(Arc::from);
    Ok(Some(CoreKey {
        authority,
        audience,
    }))
}

/// [`admit_for`] over a request's credential lines ([`HeadCredentials`]). `cred_header`:
/// retired (1.6.0, D_ROUTE_CRED_HEADER is gone): every caller passes `None`; the carriers are the
/// chain's own (D_CARRIER).
pub(crate) fn judge(
    head: &HeadCredentials,
    chain: &NativeChain,
    _cred_header: Option<&str>,
    gov: Option<&GovState>,
    audience: Option<&str>,
    now: u64,
) -> Result<Option<CoreKey>, DataRefused> {
    judge_for(head, chain, None, gov, AudienceRule::Exact(audience), now)
}

/// [`judge`] under an audience rule: the delegate surface judges with `Protected`.
pub(crate) fn judge_for(
    head: &HeadCredentials,
    chain: &NativeChain,
    _cred_header: Option<&str>,
    gov: Option<&GovState>,
    rule: AudienceRule<'_>,
    now: u64,
) -> Result<Option<CoreKey>, DataRefused> {
    // The open relay reads no credential.
    if chain.is_open() {
        return Ok(None);
    }
    let presented = Presented::scan(head.fields(), |name| chain.reads_header(name));
    admit_for(gov, &presented, chain.admits_keys(), rule, now)
}

/// Whether `key` carries the scope `record` requires at all, judged by the one grant judgement
/// ([`crate::plane_grants::grant::holds_kind`]): KEY ACCESS IS DENY BY DEFAULT (architecture rule 7),
/// so the key must hold a grant of a kind the record names (its walk kind or a selected kind). A
/// key that states no grant list, a key granted only other kinds and an admin key (it carries no
/// data-plane grant) hold none. A route whose record states scope none requires none. A listing
/// names its walk kind and is judged like every other route: a key that holds no grant of that
/// kind is refused (403), never shown an empty list. Necessary, never sufficient: which names the
/// key may use is judged by the walk and the selection.
pub(crate) fn holds_record_scope(record: &RouteRecord, key: &VirtualKey) -> bool {
    record.scope.is_none()
        || record
            .scope
            .kinds()
            .any(|kind| crate::plane_grants::grant::holds_kind(key, kind))
}

/// The `WWW-Authenticate` text of a data route's 401, chosen once where the route is bound
/// (`NativeDataRoute::bind`):
///
/// 1. the challenge the chain's first instance that states one declares (`D_CHALLENGE`,
///    `instance`), written for the route (`native_data::instance_challenge`);
/// 2. else, where the chain names `keys` (`keys`), core's own: a credential `keys` admits is one
///    core issued, no plugin instance is involved in it, so none states its challenge and the
///    route's plane needs to state none. Core's issuer renders it for the route's `audience`
///    (`issuer::seam::challenge`); a route bound to no audience, or a deployment with no
///    `public_url`, gets none from it (nothing core issues is admitted there);
/// 3. else the plane's own route challenge (`plane`, already written for the route);
/// 4. else none: core's generic challenge.
///
/// `instance` is `None` on a chain that never answers 401 (the open relay), which names no `keys`.
pub(crate) fn route_challenge(
    instance: Option<&str>,
    keys: bool,
    public_url: Option<&str>,
    seat_url: Option<&str>,
    audience: Option<&str>,
    plane: Option<Box<str>>,
) -> Option<Box<str>> {
    instance
        .and_then(|text| super::native_data::instance_challenge(text, public_url, seat_url))
        .or_else(|| {
            keys.then(|| crate::issuer::seam::challenge(public_url, audience))
                .flatten()
        })
        .or(plane)
}

/// The built-in member `keys`, admitting a credential core's issuer answered live for (`issued`)
/// on a route bound to `audience`: only a chain that names `keys` admits one (the admin chain never
/// does), and only where the grant names exactly the route's audience (a route bound to none
/// admits none: every grant core issues names one). Every refusal is the one 401.
pub(crate) fn admit_issued(
    issued: Issued,
    keys_member: bool,
    audience: Option<&str>,
) -> Result<Issued, DataRefused> {
    if keys_member && audience == Some(issued.audience.as_str()) {
        Ok(issued)
    } else {
        Err(DataRefused::Credential)
    }
}

/// The token of an `authorization` value that is a plain bearer: scheme `Bearer`, a token that is
/// not empty and is not one core signed. `None` for any other value.
pub(crate) fn bearer_of(value: &[u8]) -> Option<&str> {
    std::str::from_utf8(value).ok().filter(|value| {
        value.split_once(' ').is_some_and(|(scheme, token)| {
            let token = token.trim();
            scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty() && !is_core_signed(token)
        })
    })
}

/// What core's issuer answers for the bearers a head presents (`cred_header`: the route's own
/// credential header). `Ok(Some)`: one bearer is a credential it issued and holds live, and it is
/// the head's one credential; `Ok(None)`: the issuer issued none of them (or there is no issuer),
/// so the chain judges the head. One it issued that is dead, or beside another credential, is the
/// one 401; an issuer that cannot answer is 503. A credential the issuer answers for is therefore
/// never handed on to a chain instance, whatever the answer.
///
/// A proof-of-possession presentation is not asked here: its proof was proven and its grant answered once, before
/// this (`native_sender::judge`, [`super::native_sender::Sender::Proven`]), and a bound token presented
/// as a bearer was refused.
///
/// Each bearer is lent from the head ([`HeadCredentials`], which holds the head across the
/// judgement): no copy of it is made.
pub(crate) async fn issued(
    app: &App,
    head: &HeadCredentials,
    chain: &NativeChain,
    _cred_header: Option<&str>,
) -> Result<Option<Issued>, DataRefused> {
    let Some(issuer) = app.issuer.as_ref() else {
        return Ok(None);
    };
    // The open relay reads no credential.
    if chain.is_open() {
        return Ok(None);
    }
    let snapshot = head.snapshot();
    let (bearers, others) = issued_lines(head);
    // The URL the request was received at (a bearer carries no proof, so nothing is proven
    // against it).
    let url = app
        .public_url
        .as_deref()
        .and_then(|public| super::native_sender::received_at(public, snapshot.path()))
        .unwrap_or_default();
    let mut found = None;
    for bearer in &bearers {
        let fields = [("authorization", *bearer)];
        let presented = crate::issuer::seam::Presentation {
            method: snapshot.method(),
            url: &url,
            fields: &fields,
        };
        if let Some(issued) =
            crate::issuer::seam::admission_of(crate::issuer::seam::judge(issuer, presented).await)?
        {
            found = Some(issued);
        }
    }
    // A credential core issued, beside any other: which one the caller means cannot be said.
    if found.is_some() && (bearers.len() != 1 || others != 0) {
        return Err(DataRefused::Credential);
    }
    Ok(found)
}

/// What [`issued`] reads of a head: its plain core bearers (lent from the head), and how many other
/// credentials sit beside them: an `authorization` that is not a plain core bearer, or a header the
/// chain reads that is not empty.
pub(crate) fn issued_lines(head: &HeadCredentials) -> (Vec<&str>, usize) {
    let mut bearers: Vec<&str> = Vec::new();
    let mut authorizations = 0usize;
    let mut carriers = 0usize;
    for line in head.credentials() {
        if line.authorization {
            authorizations += 1;
            if let Some(bearer) = bearer_of(line.value) {
                bearers.push(bearer);
            }
        } else if !line.value.is_empty() {
            carriers += 1;
        }
    }
    let others = authorizations - bearers.len() + carriers;
    (bearers, others)
}

#[cfg(test)]
#[path = "tests/native_keys_tests.rs"]
mod tests;
