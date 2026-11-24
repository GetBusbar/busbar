// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Entitlements, tickets, host signing, replay claims and the KEYS_STALE refresh policy (IF §12.11).
//! The one Approve judgement of a caller's grant, which the request walk and ENTITLE both answer by, is [`grant`].
//! The frozen contract is below; W1-K10's implementations: [`RequestGrants`] (entitle.rs), [`SealedTickets`]
//! (tickets.rs), [`CoreJwsSigner`] (signer.rs), [`KeyRefresh`] (refresh.rs). The replay guard lives in
//! `crate::ingress::replay`. Core holds no signed-ingress verifier (D6): a signed route is verified only by its
//! bound auth instance, whose REPLAY answer is claimed through [`ReplayGuard`].

use busbar_plugin_abi::host_side::caller::{BoxFut, Caller};
use busbar_ports::auth::Identity;

use crate::plugin_records::RecordsDenied;

mod entitle;
pub mod grant;
mod refresh;
mod signer;
mod tickets;

pub use entitle::{GrantResolver, RequestGrants};
pub use refresh::KeyRefresh;
pub use signer::CoreJwsSigner;
pub use tickets::{SealedTickets, TICKET_MARKER};

/// A core-owned sub-namespace of `who`'s records namespace: (who.plugin, who.name, `tag`) (IF §12.11 "CoreStore
/// namespace (who.plugin, who.name, "ticket")"). The tag rides in the configured-name half after a NUL, which no
/// configured instance name holds, so a plugin's own RECORD/STORE namespace never reaches these rows.
pub(crate) fn core_name(name: &str, tag: &str) -> String {
    let mut out = String::with_capacity(name.len() + 1 + tag.len());
    out.push_str(name);
    out.push('\0');
    out.push_str(tag);
    out
}

/// `who` re-addressed at its core sub-namespace `name` (from [`core_name`]).
pub(crate) fn core_caller<'a>(who: &Caller<'a>, name: &'a str) -> Caller<'a> {
    Caller { name, ..*who }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/restricted_key_other_kind.rs"]
mod restricted_key_other_kind;

#[cfg(test)]
#[path = "tests/one_judgement_everywhere.rs"]
mod one_judgement_everywhere;

#[cfg(test)]
#[path = "tests/member_set_grant_generated.rs"]
mod member_set_grant_generated;

/// ENTITLE. The grant set of the verified principal (or ticket) is resolved once per request by the existing
/// entitlement code (today's core principal grant resolver) and cached on the request; `check` is a lookup.
pub trait Entitlements: Send + Sync + 'static {
    fn check(&self, who: &Caller<'_>, identity: &[u8], grant: &str) -> bool;

    /// ENTITLE for a request whose admission judged its principal as the governed key `admitted` (a registry key,
    /// a ticket's issuer key, or the key a role binding grants the verified identity): the answer is that key's
    /// grant as it stands now, by the rule admission judged it. `None`: the request was not admitted as a key, and
    /// the answer is [`Entitlements::check`]'s. The default asks `check` alone: it never widens what `check` says.
    fn check_admitted(
        &self,
        who: &Caller<'_>,
        identity: &[u8],
        admitted: Option<&std::sync::Arc<busbar_contract::records::VirtualKey>>,
        grant: &str,
    ) -> bool {
        let _ = admitted;
        self.check(who, identity, grant)
    }
}
/// I_ISSUE_FOR_RESOURCE and issued-credential admission on a HOLDER data route. A ticket is sealed with a core
/// key (AEAD_SEAL through busbar-crypto, key in custody, shared by every replica), binds (plane plugin, plane
/// instance **name**, ticket id, subject, scope, audience, expiry, once), and is accepted only on a HOLDER data
/// route of an instance with the same plugin and name and a matching audience, on any replica and after a restart
/// or reconfigure. It is the one single-use credential service for every plane: a plane names only the resource
/// the ticket admits (IR_RESOURCE), core issues, seals and spends it. **Round 15: the record and single use are
/// core's again**, as today: a ticket that is ISSUE_ONCE or carries a record has one row in CoreStore namespace
/// (who.plugin, who.name, "ticket"), keyed by the ticket id, TTL = the ticket's life, holding the record bytes
/// (possibly empty). The client-facing text is `<prefix><core marker "bbt1."><base64url sealed body>`.
pub struct TicketMint<'a> {
    pub subject: &'a str,
    pub scope: &'a str,
    pub audience: &'a str,
    pub ttl_s: u64,
    /// ISSUE_ONCE.
    pub once: bool,
    /// Client-facing prefix ("" when none; I_ISSUE_FOR_RESOURCE states none). When non-empty: ≤ 16 bytes,
    /// `[A-Za-z0-9_-]`.
    pub prefix: &'a str,
    /// IR_RECORD (empty when absent), ≤ MAX_ISSUED_RECORD.
    pub record: &'a [u8],
}
/// The admitted ticket (IF §12.11). W1-K10: the IF's `record` type is `zeroize::Zeroizing<Vec<u8>>`, which core
/// bans (clippy-crate-wide disallowed-types, LR-094); it is its named replacement `SecureVec`, as for every other
/// W0-ABI secret value.
pub struct TicketAdmitted {
    pub identity: Identity,
    pub record: Option<busbar_contract::secure::SecureVec>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketDenied {
    /// The seal does not open, or plugin/name/audience do not match (R_BAD_CREDENTIAL).
    Invalid,
    /// R_EXPIRED.
    Expired,
    /// An ISSUE_ONCE ticket already admitted a request, on any replica (R_REPLAYED, audit `ticket_replay`).
    Replayed,
    /// The store could not be reached: refuse, fail closed (R_DENIED with core's text, audited).
    Unavailable,
}
pub trait Tickets: Send + Sync + 'static {
    /// I_ISSUE_FOR_RESOURCE. Seals the ticket; when `once` or `record` is non-empty, writes its row first and
    /// answers only after the write is durable (today's "may pend until durably published").
    fn mint<'a>(
        &'a self,
        who: &'a Caller<'_>,
        m: TicketMint<'a>,
    ) -> BoxFut<'a, Result<(Box<str>, u64 /*expires_at_s*/), RecordsDenied>>;
    /// Pure and sync, no crypto and no store: the credential holds core's ticket marker `bbt1.` right after a
    /// prefix of ≤ 16 bytes of `[A-Za-z0-9_-]`. Used only to classify a request on a HOLDER data route that also
    /// admits issued credentials.
    fn is_ticket(&self, credential: &str) -> bool;
    /// Issued-credential admission (a step of the HOLDER chain, keyed on the sealed resource). Opens the seal and
    /// checks plugin, name, audience and expiry; then: `once` => one atomic take of the row (read and delete in one
    /// store commit; no row => Replayed), so exactly one request on any replica is admitted; not once but with a
    /// row => read it. The record (if any) becomes `PlaneReq.ticket_record`.
    fn admit<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        audience: &'a str,
        credential: &'a str,
        now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>>;
}
/// SIGN. The host's signing key (the existing notary/stamp signer seam, CRYPTO-SEAM §2.6 `Signer`), so keys may
/// live in KMS/HSM. Core picks alg and kid. Never available to a plugin as key bytes.
pub trait HostSigner: Send + Sync + 'static {
    fn sign_jws<'a>(
        &'a self,
        who: &'a Caller<'_>,
        payload: &'a [u8],
        detached: bool,
    ) -> BoxFut<'a, Result<SignedJws, RecordsDenied>>;
}
pub enum SignedJws {
    Compact(Box<str>),
    Detached {
        protected: Box<str>,
        signature: Box<str>,
    },
}
/// Replay claims (auth REPLAY answers, a bound signed route's included). One atomic put-if-absent in the CoreStore namespace
/// (who.plugin, who.name, "replay"), visible to every replica, ttl clamped 1..=86_400 s. Ok(true) = first
/// sighting (admit); Ok(false) = replay (refuse R_REPLAYED, audit `auth_replay`). Unavailable => refuse
/// (fail closed). Owner K10.
pub trait ReplayGuard: Send + Sync + 'static {
    /// The original replay window's absolute cutoff, unchanged by store waits or retries.
    fn claim_until<'a>(
        &'a self,
        who: &'a Caller<'_>,
        key: &'a [u8],
        expires_at_s: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>>;
    fn claim<'a>(
        &'a self,
        who: &'a Caller<'_>,
        key: &'a [u8],
        ttl_s: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>>;
}
