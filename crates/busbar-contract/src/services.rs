// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST SERVICES, AS THE HOST'S TWO HALVES SHARE THEM (`BUSBAR-1.6.0.md` THE DESIGN, host

pub mod codes;
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::kinds::codes::KindCode;
use crate::kinds::codes::Outcome;
use crate::services::codes::ItemSpan;

/// A reading of the kernel's one clock: defined in [`crate::clock`], named here for the services
/// that hand it out.
pub use crate::clock::Reading;

/// Opaque process-local incarnation. Cloning preserves identity; reopening never does.
/// This value is never serialized as a persistence key.
///
/// ```
/// // BOUNDARY_INCARNATION_WITNESS
/// use busbar_contract::services::{Caller, Incarnation};
/// fn retain(caller: &Caller) -> Incarnation { caller.incarnation().clone() }
/// ```
/// ```compile_fail,E0423
/// // BOUNDARY_INCARNATION_WITNESS
/// use busbar_contract::services::Incarnation;
/// let _ = Incarnation(std::sync::Arc::new(()));
/// ```
#[derive(Clone)]
pub struct Incarnation(Arc<()>);
impl PartialEq for Incarnation {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Incarnation {}
impl std::hash::Hash for Incarnation {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&Arc::as_ptr(&self.0), state);
    }
}
impl std::fmt::Debug for Incarnation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Incarnation")
    }
}

/// Core-issued authority for one validated kind binding. Implementation metadata stays
/// in the loader. The namespace retains its existing durable byte encoding.
///
/// ```compile_fail,E0451
/// use busbar_contract::services::Caller;
/// use busbar_contract::kinds::codes::KindCode;
/// fn forge(existing: &Caller) {
///     let caller = Caller { namespace: "forged".into(), kind: KindCode::Plane, ..existing.clone() };
/// }
/// ```
/// Ordinary stage passes cannot issue callers.
/// ```compile_fail,E0308
/// use busbar_contract::{caps::{Grant, Sign}, services::Caller, kinds::codes::KindCode};
/// fn forged(pass: &Grant<Sign>) { let _ = Caller::issue(pass, "forged".into(), KindCode::Plane); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    namespace: Arc<str>,
    kind: KindCode,
    incarnation: Incarnation,
}
impl Caller {
    /// Issue authority from the concrete kernel root, after descriptor validation.
    pub fn issue(_root: &crate::caps::KernelSeal, namespace: Arc<str>, kind: KindCode) -> Self {
        Self {
            namespace,
            kind,
            incarnation: Incarnation(Arc::new(())),
        }
    }
    /// Configured durable namespace; never a plugin implementation name.
    pub fn namespace(&self) -> &Arc<str> {
        &self.namespace
    }
    /// The validated kind at issuance.
    pub const fn kind(&self) -> KindCode {
        self.kind
    }
    /// Identity for transient authority maps, never persistent key encoding.
    pub fn incarnation(&self) -> &Incarnation {
        &self.incarnation
    }
    /// Whether both handles name the very same opened binding.
    pub fn same_incarnation(&self, other: &Self) -> bool {
        self.incarnation == other.incarnation
    }
    /// Isolated test fixture issuer; absent from production builds.
    #[cfg(any(test, feature = "test-seal"))]
    pub fn for_test(namespace: Arc<str>, kind: KindCode) -> Self {
        Self {
            namespace,
            kind,
            incarnation: Incarnation(Arc::new(())),
        }
    }
}

/// The error text of a service this host does not serve.
pub const UNSERVED: &str = "unimplemented";

/// Where a pended service's result goes: called once, from any thread. The mechanism stores the
pub type Later = Box<dyn FnOnce(Stored) + Send>;

/// Completion of one invocation-bound durable observation exchange.
pub type ObservationDone = Box<dyn FnOnce(Result<Vec<u8>, &'static str>) + Send>;

/// One trust key a plane names (`trust.decide`): a counterparty of the calling instance, and
/// optionally one item there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustKeyRef<'a> {
    /// The counterparty.
    pub counterparty: &'a str,
    /// The item there; `None` = the counterparty as a whole.
    pub item: Option<&'a str>,
}

/// Borrowed outbound custody request. Caller and unit authority are host supplied.
#[derive(Clone, Copy)]
pub struct OutboundAuthorization<'a> {
    /// Publish, bind, revoke or prepare (`OUTBOUND_*`).
    pub action: u32,
    /// Declared outbound need index.
    pub need: u32,
    /// Declared need member.
    pub member: &'a str,
    /// Exact final outbound URL, including request target.
    pub resource: &'a str,
    /// Public nonsecret identity; never authority.
    pub connection: &'a str,
    /// Revision required by this operation, or zero for initial publication and preparation.
    pub expected_revision: u64,
    /// Publication or preparation expiry in Unix seconds; zero for bind and revoke.
    pub expires_at_unix: u64,
    /// Credential header name, for field-value PUBLISH only.
    pub field_name: &'a str,
    /// Opaque sealed field value for PUBLISH or sealed request body for PREPARE/PUBLISH_BODY.
    pub credential: &'a [u8],
}

impl std::fmt::Debug for OutboundAuthorization<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundAuthorization")
            .field("action", &self.action)
            .field("need", &self.need)
            .field("member", &self.member)
            .field("resource", &self.resource)
            .field("connection", &self.connection)
            .field("expected_revision", &self.expected_revision)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("field_name", &self.field_name)
            .field("credential", &"[REDACTED]")
            .finish()
    }
}

/// What `snapshot.read` answers, before the loader lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Snapshot {
    /// The families, in the host's order.
    Families(Vec<crate::export_calls::Family>),
    /// Not ready yet (the recorder is not installed): the caller answers "not ready, retry".
    NotReady,
    /// Refused, for this reason (the caller was not granted the snapshot, or the host has none).
    Refused(&'static str),
}

impl Snapshot {
    /// Pointer-free completion custody. The loader lays out ABI pointers only
    /// when delivering into the current caller-owned buffer.
    pub fn stored(self) -> Stored {
        match self {
            Self::Families(families) => match serde_json::to_vec(&families) {
                Ok(bytes) => {
                    let mut stored = Stored::ready(families.len() as u64);
                    stored.bytes = bytes;
                    stored
                }
                Err(_) => {
                    let mut stored = Stored::refused("snapshot encoding failed");
                    stored.outcome = Outcome::Failed;
                    stored
                }
            },
            Self::NotReady => {
                let mut stored = Stored::refused("the snapshot is not ready");
                stored.outcome = Outcome::Failed;
                stored.value = crate::services::codes::service::SNAPSHOT_NOT_READY_VALUE;
                stored
            }
            Self::Refused(why) => Stored::refused(why),
        }
    }
}

/// A `unit.nest` request, as the host copied it out of the caller's `in`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NestAsk {
    /// The claim's verb.
    pub verb: String,
    /// The claim's target.
    pub target: String,
    /// The body.
    pub body: Vec<u8>,
}

/// A DESTINATION the host bound for an opened instance (THE DESIGN, host service `disk.append`): the
/// file the operator's configuration gives a key the plugin's manifest declares, and the rotation
/// the host applies to it. The plugin names the key; nothing here comes from the plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskDest {
    /// The declared settings key. Shared with the binding that made it: an append moves a reference,
    /// never a copy.
    pub key: Arc<str>,
    /// The path the operator configured under it, shared the same way.
    pub path: Arc<str>,
    /// Rotate before an append that finds the file at least this many bytes long; `None` = never.
    pub rotate_at: Option<u64>,
    /// HOW the host rotates a due file. The host applies it; the plugin's manifest only states the
    /// archives it wants kept (`declares.keep`), which [`DiskRotate::declared`] turns into this.
    pub rotate: DiskRotate,
}

/// How the host rotates a destination it finds due ([`DiskDest::rotate_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskRotate {
    /// Truncate the live file in place and append to it from empty: 1.5.5's request-log file sink
    /// ("roll over by truncation rather than a rename", its v1.5.5 `rotate_mb` size bound,
    /// lines 96-108 of the sink's module), one bounded file whose older lines are dropped.
    Truncate,
    /// Rename the live file into `<path>.1` .. `<path>.{keep}`, dropping the oldest archive past
    /// `keep`.
    Rename {
        /// How many archives a rotation keeps.
        keep: u32,
    },
}

impl DiskRotate {
    /// The rotation the host applies to a destination whose manifest declares `keep` for it
    #[must_use]
    pub const fn declared(keep: Option<u32>) -> Self {
        match keep {
            Some(0) => Self::Truncate,
            Some(keep) => Self::Rename { keep },
            None => DISK_ROTATE_UNDECLARED,
        }
    }
}

/// The rotation a destination gets when its manifest declares no `keep` for it: 1.5.5's
pub const DISK_ROTATE_UNDECLARED: DiskRotate = DiskRotate::Truncate;

/// How many archives the host keeps for a destination it rotates by rename without a declared
pub const DISK_KEEP: u32 = 9;

/// What one `disk.append` did, as the disk lane reports it and the mechanism stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskReport {
    /// `0` = the bytes landed; else the failed step (`DISK_OPEN_FAILED` / `DISK_APPEND_FAILED`).
    pub step: u64,
    /// Whether the file was renamed to its first archive before the append. A truncation in place
    /// is not reported: 1.5.5's request-log sink reported none (lines 96-108 of the sink's module
    /// at v1.5.5).
    pub rotated: bool,
    /// The rotation steps that failed (`DISK_RETENTION_FAILED` | ...).
    pub faults: u8,
    /// For a failed step: why, in the operating system's words.
    pub error: &'static str,
}

impl DiskReport {
    /// The report as the mechanism stores it under the call's handle: READY or FAILED, the step in
    #[must_use]
    pub fn stored(self) -> Stored {
        let value = self.step | (u64::from(self.rotated) << 8) | (u64::from(self.faults) << 16);
        Stored {
            outcome: if self.step == 0 {
                Outcome::Ready
            } else {
                Outcome::Failed
            },
            error: self.error,
            bytes: Vec::new(),
            spans: Vec::new(),
            ..Stored::ready(value)
        }
    }

    /// The report a stored READY or FAILED `disk.append` holds ([`Self::stored`]'s inverse).
    #[must_use]
    pub fn of(stored: &Stored) -> Self {
        Self {
            step: stored.value & 0xff,
            rotated: (stored.value >> 8) & 1 == 1,
            faults: ((stored.value >> 16) & 0xff) as u8,
            error: stored.error,
        }
    }
}

/// THE HOST-HELD CREDENTIAL CUSTODY READ: the secret of credential `id` of `kind`, read by the auth
/// ISSUED_WANTED lookup (`busbar_kernel::issued::CredentialIssued`).
pub trait CredentialRead: Send + Sync {
    /// The secret and its liveness.
    fn read(&self, kind: &str, id: &str) -> (crate::redacted::Secret<String>, bool);

    /// Whether a read can be answered yet (a source set late cannot, until it is).
    fn installed(&self) -> bool {
        true
    }
}

/// A `records.list` request, as the host copied it out of the caller's `in`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordsList {
    /// The record kind.
    pub kind: String,
    /// The key prefix; empty = every key.
    pub prefix: Vec<u8>,
    /// List after this key; `None` = from the first.
    pub after: Option<Vec<u8>>,
    /// The most records; `0` = as many as one answer carries.
    pub limit: u32,
}

/// One service result, as the host stores it under its handle. Its bytes may carry a credential:
/// every copy wipes them on drop, and Debug never prints their contents.
#[derive(Clone, PartialEq, Eq)]
pub struct Stored {
    /// The outcome.
    pub outcome: Outcome,
    /// The scalar answer.
    pub value: u64,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The spans over them.
    pub spans: Vec<ItemSpan>,
    /// The reason, for FAILED/REFUSED.
    pub error: &'static str,
}

impl std::fmt::Debug for Stored {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stored")
            .field("outcome", &self.outcome)
            .field("value", &self.value)
            .field("bytes", &"<redacted>")
            .field("spans", &self.spans)
            .field("error", &self.error)
            .finish()
    }
}

impl Drop for Stored {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.bytes.zeroize();
    }
}

impl Stored {
    /// READY with `value` and no buffer.
    #[must_use]
    pub fn ready(value: u64) -> Self {
        Self {
            outcome: Outcome::Ready,
            value,
            bytes: Vec::new(),
            spans: Vec::new(),
            error: "",
        }
    }

    /// REFUSED for `why`.
    #[must_use]
    pub fn refused(why: &'static str) -> Self {
        Self {
            outcome: Outcome::Refused,
            error: why,
            bytes: Vec::new(),
            spans: Vec::new(),
            ..Self::ready(0)
        }
    }

    /// REFUSED for `why`, read as UNSERVED
    /// ([`REFUSED_UNSERVED`](crate::services::codes::service::REFUSED_UNSERVED)): the host backs this
    /// service for no caller here. Answer it only after the caller's own standing is judged, so a
    /// misconfigured caller is refused, never unserved.
    #[must_use]
    pub fn unserved(why: &'static str) -> Self {
        Self {
            value: crate::services::codes::service::REFUSED_UNSERVED,
            bytes: Vec::new(),
            spans: Vec::new(),
            ..Self::refused(why)
        }
    }
}

/// What a service body did.
#[derive(Debug)]
pub enum Ran {
    /// Finished.
    Now(Stored),
    /// Handed its [`Later`] on; the answer pends.
    Later,
}

/// THE LIST RULE: `stored` (the store's rows under the prefix) with `queued` laid over them, the
#[must_use]
pub fn merge_list(
    stored: Vec<(Vec<u8>, Vec<u8>)>,
    queued: Vec<(Vec<u8>, Vec<u8>)>,
    after: Option<&[u8]>,
    limit: usize,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    if limit == 0 {
        return Vec::new();
    }
    let ordered = |rows: &[(Vec<u8>, Vec<u8>)]| rows.windows(2).all(|pair| pair[0].0 < pair[1].0);
    if ordered(&stored) && ordered(&queued) {
        let after_cursor = |rows: Vec<(Vec<u8>, Vec<u8>)>| {
            let start = after.map_or(0, |cursor| {
                rows.partition_point(|(key, _)| key.as_slice() <= cursor)
            });
            rows.into_iter().skip(start).peekable()
        };
        let mut stored = after_cursor(stored);
        let mut queued = after_cursor(queued);
        return std::iter::from_fn(|| match (stored.peek(), queued.peek()) {
            (Some((left, _)), Some((right, _))) if left < right => stored.next(),
            (Some((left, _)), Some((right, _))) if left == right => {
                let _ = stored.next();
                queued.next()
            }
            (_, Some(_)) => queued.next(),
            _ => stored.next(),
        })
        .filter(|(_, value)| !value.is_empty())
        .take(limit)
        .collect();
    }
    let mut rows = BTreeMap::new();
    for (key, value) in stored.into_iter().chain(queued) {
        if after.is_none_or(|cursor| key.as_slice() > cursor) {
            rows.insert(key, value);
        }
    }
    rows.into_iter()
        .filter(|(_, value)| !value.is_empty())
        .take(limit)
        .collect()
}

/// The decimal digits of a chained record's sequence in its listed key ([`chain_key`]).
pub const CHAIN_SEQ_DIGITS: usize = 20;

/// THE LISTED KEY of record `seq` of the chain `scope`, of a record kind its plane declares chained
#[must_use]
pub fn chain_key(scope: &[u8], seq: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(scope.len() + 1 + CHAIN_SEQ_DIGITS);
    key.extend_from_slice(scope);
    key.push(b'/');
    let mut digits = [b'0'; CHAIN_SEQ_DIGITS];
    let mut remaining = seq;
    for digit in digits.iter_mut().rev() {
        *digit += (remaining % 10) as u8;
        remaining /= 10;
    }
    key.extend_from_slice(&digits);
    key
}

/// The chain and the sequence a listed key of a chained record kind names ([`chain_key`]); `None`
#[must_use]
pub fn chain_key_parts(key: &[u8]) -> Option<(&[u8], u64)> {
    let cut = key.len().checked_sub(CHAIN_SEQ_DIGITS + 1)?;
    let (scope, rest) = key.split_at(cut);
    if scope.is_empty() || rest.first() != Some(&b'/') {
        return None;
    }
    let digits = &rest[1..];
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let seq = std::str::from_utf8(digits).ok()?.parse().ok()?;
    Some((scope, seq))
}

#[cfg(test)]
#[path = "tests/services_tests.rs"]
mod tests;
