// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Logical conditional record publication. The guest names no physical key or operation id.

use core::fmt;

use crate::abi::mechanism::{extensions, ticket::Ticket};
use crate::abi::sdk::secret_bytes::SecretBytes;
use crate::abi::sdk::wipe::wipe_bytes;
use crate::secure::SecureVec;
use zeroize::Zeroize;

const REDACTED: &str = "<redacted>";

/// The exact state a predicate requires.
#[derive(Clone, PartialEq, Eq)]
pub enum Expected {
    /// No record at this address.
    Absent,
    /// Exactly these bytes at this address.
    Bytes(Vec<u8>),
}

impl fmt::Debug for Expected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Bytes(_) => f.debug_tuple("Bytes").field(&REDACTED).finish(),
        }
    }
}

impl Zeroize for Expected {
    fn zeroize(&mut self) {
        if let Self::Bytes(bytes) = self {
            bytes.zeroize();
        }
    }
}

/// A definitive transaction decision, distinct from an operation-id body conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// All mutations and their applied receipt committed, or that exact receipt replayed.
    Applied,
    /// A predicate failed; no mutations or receipt were written.
    ConditionConflict,
}

/// Host capability, present only with a supporting configured store.
pub const CAPABILITY: &str = "busbar.plane.record-transaction/1";
/// Statement-only guarded record kind indices: count followed by little-endian u32 indices.
pub const REQUIRED_KINDS: &str = "busbar.plane.record-transaction.required-kinds/1";
/// Statement-only opt-in: unrelated operations may run without transactional storage.
/// Guarded kinds still forbid ordinary writes; each conditional operation requires
/// the actual host capability before any dependent external effect.
pub const OPTIONAL: &str = "busbar.plane.record-transaction.optional/1";
/// Pending logical intent.
pub const INTENT: &str = "busbar.plane.record-transaction";
/// Definitive result of the exact pending intent.
pub const RESULT: &str = "busbar.plane.record-transaction.result";
/// Outcome-only receipt for an original submitted commit whose normal operation ended.
pub const SETTLEMENT: &str = "busbar.plane.record-transaction.settlement";
/// Acknowledgement that the exact original receipt's local obligations were consumed.
pub const SETTLEMENT_ACK: &str = "busbar.plane.record-transaction.settlement-ack";
/// Read-only chain incarnation observation, issued before planning reads.
pub const OBSERVE: &str = "busbar.plane.record-transaction.observe";
/// The immutable original chain incarnation.
pub const OBSERVED: &str = "busbar.plane.record-transaction.observed";
/// Malformed or unsupported exchange.
pub const INVALID: &str = "invalid conditional record exchange";

/// One logical comparison under the instance's declared record kind.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordPredicate {
    /// Declared kind index.
    pub kind: u32,
    /// Logical key.
    pub key: Vec<u8>,
    /// Required pre-state.
    pub expected: Expected,
}

impl fmt::Debug for RecordPredicate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordPredicate")
            .field("kind", &self.kind)
            .field("key", &REDACTED)
            .field("expected", &self.expected)
            .finish()
    }
}

/// One logical record mutation.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordMutation {
    /// Put nonempty bytes.
    Put {
        /// Declared record kind index.
        kind: u32,
        /// Logical key.
        key: Vec<u8>,
        /// Nonempty bytes.
        value: Vec<u8>,
    },
    /// Remove a record.
    Delete {
        /// Declared record kind index.
        kind: u32,
        /// Logical key.
        key: Vec<u8>,
    },
}

impl fmt::Debug for RecordMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Put { kind, .. } => f
                .debug_struct("Put")
                .field("kind", kind)
                .field("key", &REDACTED)
                .field("value", &REDACTED)
                .finish(),
            Self::Delete { kind, .. } => f
                .debug_struct("Delete")
                .field("kind", kind)
                .field("key", &REDACTED)
                .finish(),
        }
    }
}

/// One logical chain operation, sealed by the kernel inside the same transaction.
#[derive(Clone, PartialEq, Eq)]
pub enum ChainMutation {
    /// Assert the original incarnation without changing the chain.
    Check {
        /// Declared chained record kind index.
        kind: u32,
        /// Logical chain scope.
        scope: Vec<u8>,
        /// Original incarnation observed before fresh state reads.
        life: Expected,
    },
    /// Append content.
    Append {
        /// Declared chained record kind index.
        kind: u32,
        /// Logical chain scope.
        scope: Vec<u8>,
        /// Original incarnation observed before fresh state reads; never recaptured at commit.
        life: Expected,
        /// Content for the host to frame and sign.
        content: Vec<u8>,
    },
    /// Drop a scope.
    Drop {
        /// Declared chained record kind index.
        kind: u32,
        /// Logical chain scope.
        scope: Vec<u8>,
        /// Original incarnation observed before fresh state reads.
        life: Expected,
    },
}

impl fmt::Debug for ChainMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Check { kind, life, .. } => f
                .debug_struct("Check")
                .field("kind", kind)
                .field("scope", &REDACTED)
                .field("life", life)
                .finish(),
            Self::Append { kind, life, .. } => f
                .debug_struct("Append")
                .field("kind", kind)
                .field("scope", &REDACTED)
                .field("life", life)
                .field("content", &REDACTED)
                .finish(),
            Self::Drop { kind, life, .. } => f
                .debug_struct("Drop")
                .field("kind", kind)
                .field("scope", &REDACTED)
                .field("life", life)
                .finish(),
        }
    }
}

/// Immutable guest intent; correlation is local to the current host ticket epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalCandidate {
    /// Nonzero monotonically increasing candidate identity within an epoch.
    pub correlation: u64,
    /// Exact comparisons.
    pub predicates: Vec<RecordPredicate>,
    /// Record changes.
    pub mutations: Vec<RecordMutation>,
    /// Chain changes.
    pub chains: Vec<ChainMutation>,
}
/// Definitive failure; uncertain storage outcomes never produce a receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionalFailure {
    /// Authority, capability or storage refusal.
    Refused(&'static str),
    /// Kernel operation identity conflict.
    OpIdConflict,
    /// The replay horizon ended without a definitive answer. Never replan this candidate.
    Indeterminate,
}
/// The exact candidate's definitive result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalResult {
    /// Original candidate correlation.
    pub correlation: u64,
    /// Definitive decision.
    pub decision: Result<Decision, ConditionalFailure>,
}
/// Host-issued authority for this operation. Never transferable between tickets or epochs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capability {
    /// Actual host ticket.
    pub ticket: Ticket,
    /// Host service epoch.
    pub epoch: u64,
}
impl Capability {
    fn validate(self) -> Result<(), &'static str> {
        if self.ticket.is_none() || self.epoch == 0 {
            return Err(INVALID);
        }
        Ok(())
    }
}

/// Fully owned intent copied while the answer lease lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Capability read from this crossing.
    pub capability: Capability,
    /// Immutable logical candidate.
    pub candidate: ConditionalCandidate,
}

// Each impl below does exactly what its field-by-field `Zeroize` calls did: a `Vec<u8>` wipes its
// whole capacity and empties, an `Expected` wipes its bytes, a list wipes each element, empties and
// volatile-zeroes its spare capacity (`Zeroize for Vec<T>`).
impl Zeroize for RecordPredicate {
    fn zeroize(&mut self) {
        wipe_predicate(self);
    }
}
impl Zeroize for RecordMutation {
    fn zeroize(&mut self) {
        wipe_mutation(self);
    }
}
impl Zeroize for ChainMutation {
    fn zeroize(&mut self) {
        wipe_chain(self);
    }
}
impl Zeroize for ConditionalCandidate {
    fn zeroize(&mut self) {
        wipe_candidate(self);
    }
}
impl Zeroize for Request {
    fn zeroize(&mut self) {
        wipe_candidate(&mut self.candidate);
    }
}

/// `Zeroize for Expected`: its bytes, if any, wiped whole.
fn wipe_expected(expected: &mut Expected) {
    if let Expected::Bytes(bytes) = expected {
        wipe_bytes(bytes);
    }
}
fn wipe_predicate(p: &mut RecordPredicate) {
    wipe_bytes(&mut p.key);
    wipe_expected(&mut p.expected);
}
fn wipe_mutation(m: &mut RecordMutation) {
    match m {
        RecordMutation::Put { key, value, .. } => {
            wipe_bytes(key);
            wipe_bytes(value);
        }
        RecordMutation::Delete { key, .. } => wipe_bytes(key),
    }
}
fn wipe_chain(m: &mut ChainMutation) {
    match m {
        ChainMutation::Check { scope, life, .. } | ChainMutation::Drop { scope, life, .. } => {
            wipe_bytes(scope);
            wipe_expected(life);
        }
        ChainMutation::Append {
            scope,
            life,
            content,
            ..
        } => {
            wipe_bytes(scope);
            wipe_expected(life);
            wipe_bytes(content);
        }
    }
}
fn wipe_candidate(c: &mut ConditionalCandidate) {
    wipe_list(&mut c.predicates, wipe_predicate);
    wipe_list(&mut c.mutations, wipe_mutation);
    wipe_list(&mut c.chains, wipe_chain);
}

/// `Zeroize for Vec<T>`: wipe every element, drop them all, then volatile-zero every byte of the
/// spare capacity (which now holds the dropped elements' bytes) and fence.
fn wipe_list<T>(items: &mut Vec<T>, wipe: fn(&mut T)) {
    for item in items.iter_mut() {
        wipe(item);
    }
    items.clear();
    let spare = items.spare_capacity_mut();
    let len = core::mem::size_of_val(spare);
    // SAFETY: `spare` is `len` bytes of the live allocation, borrowed exclusively, and
    // `MaybeUninit<u8>` carries no validity invariant and has alignment 1.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(
            spare.as_mut_ptr().cast::<core::mem::MaybeUninit<u8>>(),
            len,
        )
    };
    for byte in bytes {
        // SAFETY: an exclusive, aligned reference into the live allocation.
        unsafe { core::ptr::write_volatile(byte, core::mem::MaybeUninit::new(0)) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// A read-only chain incarnation observation bound to the host's current operation.
#[derive(Clone, PartialEq, Eq)]
pub struct Observation {
    /// Capability read from this crossing.
    pub capability: Capability,
    /// Nonzero identity, increasing across both observations and publications.
    pub correlation: u64,
    /// Declared chained record kind index.
    pub kind: u32,
    /// Logical scope.
    pub scope: Vec<u8>,
}

impl fmt::Debug for Observation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Observation")
            .field("capability", &self.capability)
            .field("correlation", &self.correlation)
            .field("kind", &self.kind)
            .field("scope", &REDACTED)
            .finish()
    }
}

/// Original chain life, to retain before fresh reads and carry into the candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationResult {
    /// Original observation identity.
    pub correlation: u64,
    /// Absent or exact incarnation bytes; never inferred from task contents.
    pub result: Result<Expected, ConditionalFailure>,
}

/// An immutable original observation, retaining the logical address with its CAS bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ObservedChain {
    /// Declared chained record kind index.
    pub kind: u32,
    /// Original logical scope.
    pub scope: Vec<u8>,
    /// Original incarnation, never refreshed while preparing or replaying a candidate.
    pub life: Expected,
}

impl fmt::Debug for ObservedChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservedChain")
            .field("kind", &self.kind)
            .field("scope", &REDACTED)
            .field("life", &self.life)
            .finish()
    }
}

impl Observation {
    /// Associate the result from [`read_observed`] with the same observation used to decode it.
    /// A detached result carries only its correlation. Keep it paired with that observation,
    /// since another ticket or epoch can reuse the same correlation.
    pub fn observed(&self, result: ObservationResult) -> Result<ObservedChain, ConditionalFailure> {
        self.capability
            .validate()
            .map_err(ConditionalFailure::Refused)?;
        if self.correlation == 0 || result.correlation != self.correlation {
            return Err(ConditionalFailure::Refused(INVALID));
        }
        let life = result.result?;
        if matches!(&life, Expected::Bytes(bytes) if bytes.len() != 8) {
            return Err(ConditionalFailure::Refused(INVALID));
        }
        Ok(ObservedChain {
            kind: self.kind,
            scope: self.scope.clone(),
            life,
        })
    }
}

trait Encode {
    fn extend_from_slice(&mut self, bytes: &[u8]);
    fn push(&mut self, byte: u8) {
        self.extend_from_slice(&[byte]);
    }
}

impl Encode for SecretBytes {
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        SecretBytes::extend_from_slice(self, bytes);
    }
    fn push(&mut self, byte: u8) {
        SecretBytes::push(self, byte);
    }
}

struct EncodedSize(usize);

impl Encode for EncodedSize {
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

fn expected(out: &mut impl Encode, value: &Expected) -> Result<(), &'static str> {
    match value {
        Expected::Absent => out.push(0),
        Expected::Bytes(bytes) => {
            out.push(1);
            blob(out, bytes)?;
        }
    }
    Ok(())
}

fn blob(out: &mut impl Encode, value: &[u8]) -> Result<(), &'static str> {
    out.extend_from_slice(
        &u32::try_from(value.len())
            .map_err(|_| INVALID)?
            .to_le_bytes(),
    );
    out.extend_from_slice(value);
    Ok(())
}
fn count(out: &mut impl Encode, n: usize) -> Result<(), &'static str> {
    out.extend_from_slice(&u32::try_from(n).map_err(|_| INVALID)?.to_le_bytes());
    Ok(())
}
/// The capability's wire form: version 1, ticket slot and generation, epoch.
fn authority_bytes(c: Capability) -> [u8; 20] {
    let mut out = [0; 20];
    out[..4].copy_from_slice(&1_u32.to_le_bytes());
    out[4..8].copy_from_slice(&c.ticket.slot.to_le_bytes());
    out[8..12].copy_from_slice(&c.ticket.generation.to_le_bytes());
    out[12..].copy_from_slice(&c.epoch.to_le_bytes());
    out
}
/// A blob's `u32` length prefix.
fn blob_len(value: &[u8]) -> Result<[u8; 4], &'static str> {
    Ok(u32::try_from(value.len())
        .map_err(|_| INVALID)?
        .to_le_bytes())
}
/// Encode one extension entry with a length prefix covering all its parts.
fn entry_of(key: &str, parts: &[&[u8]]) -> Result<Vec<u8>, &'static str> {
    let key_len = u16::try_from(key.len()).map_err(|_| INVALID)?;
    let value_len = parts
        .iter()
        .try_fold(0u32, |total, part| {
            total.checked_add(u32::try_from(part.len()).ok()?)
        })
        .ok_or(INVALID)?;
    let capacity = extensions::entry_len(key, &[])
        .checked_add(value_len as usize)
        .ok_or(INVALID)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(|_| INVALID)?;
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&value_len.to_le_bytes());
    for part in parts {
        out.extend_from_slice(part);
    }
    Ok(out)
}
struct Read<'a>(&'a [u8]);
impl<'a> Read<'a> {
    fn expected(&mut self) -> Result<Expected, &'static str> {
        match self.take(1)?[0] {
            0 => Ok(Expected::Absent),
            1 => Ok(Expected::Bytes(self.bytes()?)),
            _ => Err(INVALID),
        }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let (a, b) = self.0.split_at_checked(n).ok_or(INVALID)?;
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| INVALID)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| INVALID)?,
        ))
    }
    /// A length-prefixed blob, borrowed from the lent bytes.
    fn slice(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    /// A length-prefixed blob, copied out: the one copy an owned public field (`key`, `scope`,
    /// `Expected::Bytes`) takes while the lease lives.
    fn bytes(&mut self) -> Result<Vec<u8>, &'static str> {
        Ok(self.slice()?.to_vec())
    }
    fn capability(&mut self) -> Result<Capability, &'static str> {
        if self.u32()? != 1 {
            return Err(INVALID);
        }
        let c = Capability {
            ticket: Ticket {
                slot: self.u32()?,
                generation: self.u32()?,
            },
            epoch: self.u64()?,
        };
        c.validate()?;
        Ok(c)
    }
    fn end(self) -> Result<(), &'static str> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}
/// Read a unique feature entry, rejecting truncated or duplicate feature envelopes.
pub fn entry<'a>(bytes: &'a [u8], key: &str) -> Result<Option<&'a [u8]>, &'static str> {
    extensions::unique(bytes, key).map_err(|_| INVALID)
}
/// Whether any feature key occurs, including a truncated feature value.
pub fn present(bytes: &[u8]) -> bool {
    extensions::present(
        bytes,
        &[
            CAPABILITY,
            REQUIRED_KINDS,
            OPTIONAL,
            INTENT,
            RESULT,
            SETTLEMENT,
            SETTLEMENT_ACK,
            OBSERVE,
            OBSERVED,
        ],
    )
}
/// Read the Statement's guarded kind set; duplicate indices are invalid.
pub fn required_kinds(bytes: &[u8]) -> Result<Vec<u32>, &'static str> {
    let Some(value) = entry(bytes, REQUIRED_KINDS)? else {
        return Ok(Vec::new());
    };
    let mut r = Read(value);
    let n = r.u32()?;
    let mut kinds = Vec::new();
    for _ in 0..n {
        kinds.push(r.u32()?);
    }
    r.end()?;
    // A handful of kinds: each is compared with those before it, in place.
    if (1..kinds.len()).any(|i| kinds[..i].contains(&kinds[i])) {
        return Err(INVALID);
    }
    Ok(kinds)
}
fn kinds_value_len(n: u32) -> Result<u32, &'static str> {
    n.checked_mul(4)
        .and_then(|len| len.checked_add(4))
        .ok_or(INVALID)
}

/// Encode the Statement's protocol support and guarded kind set together.
pub fn statement(kinds: &[u32]) -> Result<Vec<u8>, &'static str> {
    let n = u32::try_from(kinds.len()).map_err(|_| INVALID)?;
    let value_len = kinds_value_len(n)?;
    let overhead =
        extensions::entry_len(CAPABILITY, b"1") + extensions::entry_len(REQUIRED_KINDS, &[]);
    let capacity = overhead.checked_add(value_len as usize).ok_or(INVALID)?;
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(capacity).map_err(|_| INVALID)?;
    extensions::encode_into(&mut encoded, &[(CAPABILITY, b"1")]);
    encoded.extend_from_slice(&(REQUIRED_KINDS.len() as u16).to_le_bytes());
    encoded.extend_from_slice(REQUIRED_KINDS.as_bytes());
    encoded.extend_from_slice(&value_len.to_le_bytes());
    encoded.extend_from_slice(&n.to_le_bytes());
    for k in kinds {
        encoded.extend_from_slice(&k.to_le_bytes());
    }
    required_kinds(&encoded)?;
    Ok(encoded)
}
/// Declare an optional transactional feature without weakening its guarded kinds.
/// Older hosts conservatively keep the original mandatory storage requirement.
pub fn optional_statement(kinds: &[u32]) -> Result<Vec<u8>, &'static str> {
    let mut encoded = statement(kinds)?;
    encoded
        .try_reserve_exact(extensions::entry_len(OPTIONAL, b"1"))
        .map_err(|_| INVALID)?;
    extensions::encode_into(&mut encoded, &[(OPTIONAL, b"1")]);
    Ok(encoded)
}
/// Read the strict optional-storage marker; absence preserves mandatory admission.
pub fn optional(bytes: &[u8]) -> Result<bool, &'static str> {
    match entry(bytes, OPTIONAL)? {
        None => Ok(false),
        Some(b"1") => Ok(true),
        Some(_) => Err(INVALID),
    }
}

#[cfg(test)]
#[test]
fn optional_statement_preserves_guards_and_rejects_ambiguous_markers() {
    let encoded = optional_statement(&[1, 4]).unwrap();
    assert_eq!(entry(&encoded, CAPABILITY), Ok(Some(b"1".as_slice())));
    assert_eq!(required_kinds(&encoded), Ok(vec![1, 4]));
    assert_eq!(optional(&encoded), Ok(true));
    assert_eq!(optional(&statement(&[1, 4]).unwrap()), Ok(false));
    assert!(optional_statement(&[1, 1]).is_err());
    assert!(optional(&extensions::encode(&[(OPTIONAL, b"0")])).is_err());
    let mut duplicated = encoded;
    duplicated.extend_from_slice(&extensions::encode(&[(OPTIONAL, b"1")]));
    assert!(optional(&duplicated).is_err());
}
/// Read the host capability. Absence means unsupported, never a fallback to ordinary writes.
pub fn read_capability(bytes: &[u8]) -> Result<Option<Capability>, &'static str> {
    let Some(value) = entry(bytes, CAPABILITY)? else {
        return Ok(None);
    };
    let mut r = Read(value);
    let c = r.capability()?;
    r.end()?;
    Ok(Some(c))
}
/// Encode one immutable pending candidate, bound to this crossing's capability.
///
/// The returned buffer contains the candidate's confidential bytes. The caller must zeroize
/// the buffer after use and before dropping it.
pub fn encode_request(request: &Request) -> Result<Vec<u8>, &'static str> {
    Ok(encode_request_held(request)?.into_vec())
}

pub(crate) fn encode_request_held(request: &Request) -> Result<SecureVec, &'static str> {
    request.capability.validate()?;
    if request.candidate.correlation == 0 {
        return Err(INVALID);
    }

    // Measure with the same serializer before reserving or copying any candidate bytes.
    let mut body = EncodedSize(0);
    write_request_body(&mut body, request)?;
    let total = extensions::entry_len(INTENT, &[])
        .checked_add(body.0)
        .ok_or(INVALID)?;
    if total > crate::abi::mechanism::check::HARD_MAX_BYTES as usize {
        return Err(INVALID);
    }
    let mut encoded = SecretBytes::with_capacity(total);
    encoded.extend_from_slice(&(INTENT.len() as u16).to_le_bytes());
    encoded.extend_from_slice(INTENT.as_bytes());
    encoded.extend_from_slice(&u32::try_from(body.0).map_err(|_| INVALID)?.to_le_bytes());
    write_request_body(&mut encoded, request)?;
    Ok(encoded.into_secure())
}

fn write_request_body(out: &mut impl Encode, request: &Request) -> Result<(), &'static str> {
    out.extend_from_slice(&authority_bytes(request.capability));
    let c = &request.candidate;
    out.extend_from_slice(&c.correlation.to_le_bytes());
    count(out, c.predicates.len())?;
    for p in &c.predicates {
        out.extend_from_slice(&p.kind.to_le_bytes());
        blob(out, &p.key)?;
        expected(out, &p.expected)?;
    }
    count(out, c.mutations.len())?;
    for m in &c.mutations {
        match m {
            RecordMutation::Put { kind, key, value } => {
                out.push(1);
                out.extend_from_slice(&kind.to_le_bytes());
                blob(out, key)?;
                blob(out, value)?;
            }
            RecordMutation::Delete { kind, key } => {
                out.push(0);
                out.extend_from_slice(&kind.to_le_bytes());
                blob(out, key)?;
            }
        }
    }
    count(out, c.chains.len())?;
    for m in &c.chains {
        match m {
            ChainMutation::Check { kind, scope, life } => {
                out.push(2);
                out.extend_from_slice(&kind.to_le_bytes());
                blob(out, scope)?;
                expected(out, life)?;
            }
            ChainMutation::Append {
                kind,
                scope,
                life,
                content,
            } => {
                out.push(1);
                out.extend_from_slice(&kind.to_le_bytes());
                blob(out, scope)?;
                expected(out, life)?;
                blob(out, content)?;
            }
            ChainMutation::Drop { kind, scope, life } => {
                out.push(0);
                out.extend_from_slice(&kind.to_le_bytes());
                blob(out, scope)?;
                expected(out, life)?;
            }
        }
    }
    Ok(())
}

fn request_digest(request: &Request) -> Result<[u8; 32], &'static str> {
    let encoded = encode_request_held(request)?;
    Ok(crate::abi::sdk::digest::sha256(&encoded))
}

fn held_bytes(bytes: Vec<u8>) -> SecureVec {
    let bytes = SecureVec::from(bytes);
    #[cfg(test)]
    crate::abi::sdk::secret_bytes::watch(&bytes);
    bytes
}

struct HeldExpected(Expected);
impl HeldExpected {
    fn new(expected: Expected) -> Self {
        #[cfg(test)]
        if let Expected::Bytes(bytes) = &expected {
            crate::abi::sdk::secret_bytes::watch(bytes);
        }
        Self(expected)
    }
    fn take(&mut self) -> Expected {
        std::mem::replace(&mut self.0, Expected::Absent)
    }
}
impl Drop for HeldExpected {
    fn drop(&mut self) {
        wipe_expected(&mut self.0);
    }
}

struct Decoding(Request);
impl Decoding {
    fn take(mut self) -> Request {
        let candidate = &mut self.0.candidate;
        Request {
            capability: self.0.capability,
            candidate: ConditionalCandidate {
                correlation: candidate.correlation,
                predicates: std::mem::take(&mut candidate.predicates),
                mutations: std::mem::take(&mut candidate.mutations),
                chains: std::mem::take(&mut candidate.chains),
            },
        }
    }
}
impl Drop for Decoding {
    fn drop(&mut self) {
        wipe_candidate(&mut self.0.candidate);
    }
}
/// Decode and own every candidate byte before returning the plugin's answer lease.
pub fn read_request(bytes: &[u8]) -> Result<Option<Request>, &'static str> {
    if bytes.len() > crate::abi::mechanism::check::HARD_MAX_BYTES as usize {
        return Err(INVALID);
    }
    let Some(value) = entry(bytes, INTENT)? else {
        return Ok(None);
    };
    let mut r = Read(value);
    let capability = r.capability()?;
    let correlation = r.u64()?;
    if correlation == 0 {
        return Err(INVALID);
    }
    let mut decoded = Decoding(Request {
        capability,
        candidate: ConditionalCandidate {
            correlation,
            predicates: Vec::new(),
            mutations: Vec::new(),
            chains: Vec::new(),
        },
    });
    for _ in 0..r.u32()? {
        let kind = r.u32()?;
        let key = held_bytes(r.bytes()?);
        let mut expected = HeldExpected::new(r.expected()?);

        decoded.0.candidate.predicates.reserve(1);
        decoded.0.candidate.predicates.push(RecordPredicate {
            kind,
            key: key.into_vec(),
            expected: expected.take(),
        });
    }
    for _ in 0..r.u32()? {
        let tag = r.take(1)?[0];
        let kind = r.u32()?;
        let key = held_bytes(r.bytes()?);
        let value = match tag {
            0 => held_bytes(Vec::new()),
            1 => held_bytes(r.bytes()?),
            _ => return Err(INVALID),
        };
        decoded.0.candidate.mutations.reserve(1);
        decoded.0.candidate.mutations.push(match tag {
            0 => RecordMutation::Delete {
                kind,
                key: key.into_vec(),
            },
            1 => RecordMutation::Put {
                kind,
                key: key.into_vec(),
                value: value.into_vec(),
            },
            _ => unreachable!("the mutation tag was checked before handoff"),
        });
    }
    for _ in 0..r.u32()? {
        let tag = r.take(1)?[0];
        let kind = r.u32()?;
        let scope = held_bytes(r.bytes()?);
        let mut life = HeldExpected::new(r.expected()?);
        let content = match tag {
            0 | 2 => held_bytes(Vec::new()),
            1 => held_bytes(r.bytes()?),
            _ => return Err(INVALID),
        };
        decoded.0.candidate.chains.reserve(1);
        let scope = scope.into_vec();
        let life = life.take();
        decoded.0.candidate.chains.push(match tag {
            2 => ChainMutation::Check { kind, scope, life },
            0 => ChainMutation::Drop { kind, scope, life },
            1 => ChainMutation::Append {
                kind,
                scope,
                life,
                content: content.into_vec(),
            },
            _ => unreachable!("the chain tag was checked before handoff"),
        });
    }
    r.end()?;
    Ok(Some(decoded.take()))
}
/// Encode a definitive result bound to its actual ticket and epoch.
pub fn encode_result(
    request: &Request,
    result: &ConditionalResult,
) -> Result<Vec<u8>, &'static str> {
    entry_of(RESULT, &[&result_body(request, result)?])
}
/// A result's fixed-size body: authority, correlation, request digest, decision.
fn result_body(request: &Request, result: &ConditionalResult) -> Result<[u8; 61], &'static str> {
    if result.correlation != request.candidate.correlation {
        return Err(INVALID);
    }
    let mut out = [0; 61];
    out[..20].copy_from_slice(&authority_bytes(request.capability));
    out[20..28].copy_from_slice(&result.correlation.to_le_bytes());
    out[28..60].copy_from_slice(&request_digest(request)?);
    out[60] = match result.decision {
        Ok(Decision::Applied) => 0,
        Ok(Decision::ConditionConflict) => 1,
        Err(ConditionalFailure::Refused(_)) => 2,
        Err(ConditionalFailure::OpIdConflict) => 3,
        Err(ConditionalFailure::Indeterminate) => 4,
    };
    Ok(out)
}
/// Accept only the exact outstanding candidate's result; a missing result remains pending.
pub fn read_result(
    bytes: &[u8],
    request: &Request,
) -> Result<Option<ConditionalResult>, &'static str> {
    let Some(value) = entry(bytes, RESULT)? else {
        return Ok(None);
    };
    let mut r = Read(value);
    if r.capability()? != request.capability {
        return Err(INVALID);
    }
    let correlation = r.u64()?;
    if correlation != request.candidate.correlation {
        return Err(INVALID);
    }
    if r.take(32)? != request_digest(request)? {
        return Err(INVALID);
    }
    let decision = match r.take(1)?[0] {
        0 => Ok(Decision::Applied),
        1 => Ok(Decision::ConditionConflict),
        2 => Err(ConditionalFailure::Refused(
            "conditional record transaction refused",
        )),
        3 => Err(ConditionalFailure::OpIdConflict),
        4 => Err(ConditionalFailure::Indeterminate),
        _ => return Err(INVALID),
    };
    r.end()?;
    Ok(Some(ConditionalResult {
        correlation,
        decision,
    }))
}

/// A receipt delivered only to settle an original canceled commit. It grants no authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    /// The original operation's ticket and epoch, never the delivery driver's authority.
    pub capability: Capability,
    /// The immutable original commit result.
    pub result: ConditionalResult,
    /// Digest of the exact original request, as in ordinary result receipts.
    pub request_digest: [u8; 32],
}

impl Settlement {
    /// Match an existing retained request without reconstructing or resubmitting a candidate.
    pub fn matches(&self, request: &Request) -> Result<bool, &'static str> {
        Ok(self.capability == request.capability
            && self.result.correlation == request.candidate.correlation
            && self.request_digest == request_digest(request)?)
    }
}

/// The exact original identity acknowledged after outcome-only local settlement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementAck {
    /// Original operation identity, not the delivery driver.
    pub capability: Capability,
    /// Original commit correlation.
    pub correlation: u64,
    /// Digest of the exact original request.
    pub request_digest: [u8; 32],
}
impl SettlementAck {
    /// Validate this acknowledgement against the original retained commit.
    pub fn matches(&self, request: &Request) -> Result<bool, &'static str> {
        Ok(self.capability == request.capability
            && self.correlation == request.candidate.correlation
            && self.request_digest == request_digest(request)?)
    }
}

/// Encode a host-only settlement receipt using the existing immutable result body.
pub fn encode_settlement(
    request: &Request,
    result: &ConditionalResult,
) -> Result<Vec<u8>, &'static str> {
    entry_of(SETTLEMENT, &[&result_body(request, result)?])
}

/// Decode an outcome-only receipt; match it to retained Request custody before local effects.
pub fn read_settlement(bytes: &[u8]) -> Result<Option<Settlement>, &'static str> {
    let Some(body) = entry(bytes, SETTLEMENT)? else {
        return Ok(None);
    };
    let mut reader = Read(body);
    let capability = reader.capability()?;
    let correlation = reader.u64()?;
    if correlation == 0 {
        return Err(INVALID);
    }
    let request_digest = reader.take(32)?.try_into().map_err(|_| INVALID)?;
    let decision = match reader.take(1)?[0] {
        0 => Ok(Decision::Applied),
        1 => Ok(Decision::ConditionConflict),
        2 => Err(ConditionalFailure::Refused(
            "conditional record transaction refused",
        )),
        3 => Err(ConditionalFailure::OpIdConflict),
        4 => Err(ConditionalFailure::Indeterminate),
        _ => return Err(INVALID),
    };
    reader.end()?;
    Ok(Some(Settlement {
        capability,
        result: ConditionalResult {
            correlation,
            decision,
        },
        request_digest,
    }))
}

/// Acknowledge only an exact receipt consumed by outcome-only settlement. This is not a request.
pub fn encode_settlement_ack(settlement: &Settlement) -> Vec<u8> {
    entry_of(
        SETTLEMENT_ACK,
        &[
            &authority_bytes(settlement.capability),
            &settlement.result.correlation.to_le_bytes(),
            &settlement.request_digest,
        ],
    )
    .expect("fixed-size settlement acknowledgement")
}

/// Decode an outcome-only acknowledgement for the host's retained original request.
pub fn read_settlement_ack(bytes: &[u8]) -> Result<Option<SettlementAck>, &'static str> {
    let Some(body) = entry(bytes, SETTLEMENT_ACK)? else {
        return Ok(None);
    };
    let mut reader = Read(body);
    let capability = reader.capability()?;
    let correlation = reader.u64()?;
    if correlation == 0 {
        return Err(INVALID);
    }
    let request_digest = reader.take(32)?.try_into().map_err(|_| INVALID)?;
    reader.end()?;
    Ok(Some(SettlementAck {
        capability,
        correlation,
        request_digest,
    }))
}

/// Encode an observation. Pend before any planning read; retain the result unchanged.
pub fn encode_observation(request: &Observation) -> Result<Vec<u8>, &'static str> {
    request.capability.validate()?;
    if request.correlation == 0 {
        return Err(INVALID);
    }
    entry_of(
        OBSERVE,
        &[
            &authority_bytes(request.capability),
            &request.correlation.to_le_bytes(),
            &request.kind.to_le_bytes(),
            &blob_len(&request.scope)?,
            &request.scope,
        ],
    )
}
/// Copy a read-only observation request while its answer lease lives.
pub fn read_observation(bytes: &[u8]) -> Result<Option<Observation>, &'static str> {
    let Some(bytes) = entry(bytes, OBSERVE)? else {
        return Ok(None);
    };
    let mut r = Read(bytes);
    let capability = r.capability()?;
    let correlation = r.u64()?;
    if correlation == 0 {
        return Err(INVALID);
    }
    let kind = r.u32()?;
    let scope = r.bytes()?;
    r.end()?;
    Ok(Some(Observation {
        capability,
        correlation,
        kind,
        scope,
    }))
}
/// Encode the exact observation's result.
pub fn encode_observed(
    request: &Observation,
    result: &ObservationResult,
) -> Result<Vec<u8>, &'static str> {
    request.capability.validate()?;
    if request.correlation == 0 || result.correlation != request.correlation {
        return Err(INVALID);
    }
    // The result: `1` refused; `0` then the incarnation, `0` absent or `1` and its blob.
    const ZERO: &[u8] = &[0];
    const ONE: &[u8] = &[1];
    const NONE: &[u8] = &[];
    let len_bytes;
    let (tag, life_tag, life_len, life) = match &result.result {
        Ok(Expected::Absent) => (ZERO, ZERO, NONE, NONE),
        Ok(Expected::Bytes(bytes)) => {
            if bytes.len() != 8 {
                return Err(INVALID);
            }
            len_bytes = blob_len(bytes)?;
            (ZERO, ONE, &len_bytes[..], bytes.as_slice())
        }
        Err(_) => (ONE, NONE, NONE, NONE),
    };
    entry_of(
        OBSERVED,
        &[
            &authority_bytes(request.capability),
            &result.correlation.to_le_bytes(),
            &request.kind.to_le_bytes(),
            &blob_len(&request.scope)?,
            &request.scope,
            tag,
            life_tag,
            life_len,
            life,
        ],
    )
}
/// Read the original observation only on its actual ticket, epoch and correlation.
pub fn read_observed(
    bytes: &[u8],
    request: &Observation,
) -> Result<Option<ObservationResult>, &'static str> {
    let Some(bytes) = entry(bytes, OBSERVED)? else {
        return Ok(None);
    };
    let mut r = Read(bytes);
    if request.correlation == 0
        || r.capability()? != request.capability
        || r.u64()? != request.correlation
    {
        return Err(INVALID);
    }
    if r.u32()? != request.kind || r.slice()? != request.scope.as_slice() {
        return Err(INVALID);
    }
    let result = match r.take(1)?[0] {
        0 => match r.take(1)?[0] {
            0 => Ok(Expected::Absent),
            1 => {
                if r.u32()? != 8 {
                    return Err(INVALID);
                }
                Ok(Expected::Bytes(r.take(8)?.to_vec()))
            }
            _ => return Err(INVALID),
        },
        1 => Err(ConditionalFailure::Refused("chain observation refused")),
        _ => return Err(INVALID),
    };
    r.end()?;
    Ok(Some(ObservationResult {
        correlation: request.correlation,
        result,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cap() -> Capability {
        Capability {
            ticket: Ticket {
                slot: 9,
                generation: 7,
            },
            epoch: 13,
        }
    }
    fn request(capability: Capability, correlation: u64) -> Request {
        Request {
            capability,
            candidate: ConditionalCandidate {
                correlation,
                predicates: vec![],
                mutations: vec![],
                chains: vec![],
            },
        }
    }

    #[test]
    fn debug_redacts_conditional_payloads() {
        let payload = vec![211, 212, 213, 214, 215, 216, 217, 218];
        let life = Expected::Bytes(payload.clone());
        let request = Request {
            capability: cap(),
            candidate: ConditionalCandidate {
                correlation: 42,
                predicates: vec![RecordPredicate {
                    kind: 1,
                    key: payload.clone(),
                    expected: life.clone(),
                }],
                mutations: vec![
                    RecordMutation::Put {
                        kind: 2,
                        key: payload.clone(),
                        value: payload.clone(),
                    },
                    RecordMutation::Delete {
                        kind: 3,
                        key: payload.clone(),
                    },
                ],
                chains: vec![
                    ChainMutation::Check {
                        kind: 4,
                        scope: payload.clone(),
                        life: life.clone(),
                    },
                    ChainMutation::Append {
                        kind: 5,
                        scope: payload.clone(),
                        life: life.clone(),
                        content: payload.clone(),
                    },
                    ChainMutation::Drop {
                        kind: 6,
                        scope: payload.clone(),
                        life: Expected::Absent,
                    },
                ],
            },
        };
        let observation = Observation {
            capability: cap(),
            correlation: 43,
            kind: 5,
            scope: payload,
        };
        let result = ObservationResult {
            correlation: 43,
            result: Ok(life),
        };
        let observed = observation.observed(result.clone()).unwrap();

        for value in [
            &request as &dyn fmt::Debug,
            &request.candidate,
            &observation,
            &result,
            &observed,
        ] {
            for shown in [format!("{value:?}"), format!("{value:#?}")] {
                assert!(shown.contains("<redacted>"), "{shown}");
                assert!(!shown.contains("211"), "{shown}");
            }
        }

        let shown = format!("{request:?}");
        for detail in [
            "correlation: 42",
            "RecordPredicate { kind: 1",
            "Put { kind: 2",
            "Delete { kind: 3",
            "Check { kind: 4",
            "Append { kind: 5",
            "Drop { kind: 6",
            "life: Absent",
            "Bytes(\"<redacted>\")",
        ] {
            assert!(shown.contains(detail), "{shown}");
        }
    }

    #[test]
    fn fallible_encoders_reject_invalid_authority_and_mismatched_correlations() {
        for (capability, correlation, reply) in [
            (
                Capability {
                    ticket: Ticket::NONE,
                    ..cap()
                },
                1,
                1,
            ),
            (Capability { epoch: 0, ..cap() }, 1, 1),
            (cap(), 0, 0),
            (cap(), 1, 2),
        ] {
            let request = request(capability, correlation);
            let observation = Observation {
                capability,
                correlation,
                kind: 1,
                scope: vec![],
            };
            let result = ConditionalResult {
                correlation: reply,
                decision: Ok(Decision::Applied),
            };
            let observed = ObservationResult {
                correlation: reply,
                result: Ok(Expected::Absent),
            };

            if correlation == reply {
                assert_eq!(encode_request(&request), Err(INVALID));
                assert_eq!(encode_observation(&observation), Err(INVALID));
            }
            assert_eq!(encode_result(&request, &result), Err(INVALID));
            assert_eq!(encode_settlement(&request, &result), Err(INVALID));
            assert_eq!(encode_observed(&observation, &observed), Err(INVALID));
            assert_eq!(
                observation.observed(observed),
                Err(ConditionalFailure::Refused(INVALID))
            );
        }
    }

    #[test]
    fn observed_incarnation_width_is_checked_before_copying() {
        let mut request = Observation {
            capability: cap(),
            correlation: 42,
            kind: 3,
            scope: vec![4],
        };
        let absent = ObservationResult {
            correlation: 42,
            result: Ok(Expected::Absent),
        };
        let encoded = encode_observed(&request, &absent).unwrap();
        assert_eq!(read_observed(&encoded, &request), Ok(Some(absent)));
        let body = entry(&encoded, OBSERVED).unwrap().unwrap();
        for n in [0, 7, 9, 4096] {
            let value = vec![0xff; n];
            let malformed = entry_of(
                OBSERVED,
                &[
                    &body[..body.len() - 1],
                    &[1],
                    &blob_len(&value).unwrap(),
                    &value,
                ],
            )
            .unwrap();
            let (allocations, decoded) =
                crate::alloc_counter::allocations_with(|| read_observed(&malformed, &request));
            assert_eq!(decoded, Err(INVALID));
            assert_eq!(allocations, 0);
            let observed = ObservationResult {
                correlation: 42,
                result: Ok(Expected::Bytes(value)),
            };
            assert_eq!(encode_observed(&request, &observed), Err(INVALID));
            assert_eq!(
                request.observed(observed),
                Err(ConditionalFailure::Refused(INVALID))
            );
        }

        let mut body = body.to_vec();
        body[20..28].copy_from_slice(&0u64.to_le_bytes());
        request.correlation = 0;
        assert_eq!(
            read_observed(&entry_of(OBSERVED, &[&body]).unwrap(), &request),
            Err(INVALID)
        );
    }

    #[test]
    fn length_overflow_cannot_erase_an_extension() {
        assert_eq!(kinds_value_len(u32::MAX / 4 - 1), Ok(u32::MAX - 3));
        assert_eq!(kinds_value_len(u32::MAX / 4), Err(INVALID));
        // Reuse the same bytes to exercise a 4 GiB aggregate on either pointer width.
        let part = vec![0; 65_536];
        let parts = vec![part.as_slice(); 65_536];
        assert_eq!(entry_of(OBSERVE, &parts), Err(INVALID));
    }

    #[test]
    fn candidate_size_limit_counts_the_envelope_before_allocating() {
        let mut request = request(cap(), 1);
        request.candidate.predicates.push(RecordPredicate {
            kind: 0,
            key: vec![],
            expected: Expected::Absent,
        });
        let overhead = encode_request(&request).unwrap().len();
        let limit = crate::abi::mechanism::check::HARD_MAX_BYTES as usize;
        request.candidate.predicates[0]
            .key
            .resize(limit - overhead + 1, 0);
        let (allocations, result) =
            crate::alloc_counter::allocations_with(|| encode_request(&request));
        assert_eq!(result, Err(INVALID));
        assert_eq!(allocations, 0);

        request.candidate.predicates[0].key.pop();
        assert_eq!(encode_request(&request).unwrap().len(), limit);
    }

    #[test]
    fn logical_wire_copies_original_life_and_refuses_truncation_duplicates_and_wrong_receipts() {
        let request = Request {
            capability: cap(),
            candidate: ConditionalCandidate {
                correlation: 2,
                predicates: vec![RecordPredicate {
                    kind: 0,
                    key: vec![0, 255],
                    expected: Expected::Absent,
                }],
                mutations: vec![RecordMutation::Delete {
                    kind: 0,
                    key: vec![0, 255],
                }],
                chains: vec![ChainMutation::Check {
                    kind: 1,
                    scope: b"task".to_vec(),
                    life: Expected::Bytes(3_u64.to_le_bytes().to_vec()),
                }],
            },
        };
        let bytes = encode_request(&request).unwrap();
        assert_eq!(read_request(&bytes), Ok(Some(request.clone())));
        for n in 1..bytes.len() {
            assert!(read_request(&bytes[..n]).is_err());
        }
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes);
        assert!(read_request(&duplicate).is_err());
        let result = ConditionalResult {
            correlation: 2,
            decision: Err(ConditionalFailure::Indeterminate),
        };
        let bytes = encode_result(&request, &result).unwrap();
        assert_eq!(read_result(&bytes, &request), Ok(Some(result)));
        let mut changed = request.clone();
        changed.candidate.predicates.clear();
        assert!(read_result(&bytes, &changed).is_err());
        let mut changed = request;
        changed.capability.epoch += 1;
        assert!(read_result(&bytes, &changed).is_err());
    }
    #[test]
    fn settlement_and_ack_bind_the_original_request_without_submission_authority() {
        let request = Request {
            capability: cap(),
            candidate: ConditionalCandidate {
                correlation: 17,
                predicates: vec![RecordPredicate {
                    kind: 1,
                    key: b"original".to_vec(),
                    expected: Expected::Absent,
                }],
                mutations: vec![RecordMutation::Delete {
                    kind: 1,
                    key: b"original".to_vec(),
                }],
                chains: Vec::new(),
            },
        };
        for decision in [
            Ok(Decision::Applied),
            Ok(Decision::ConditionConflict),
            Err(ConditionalFailure::Indeterminate),
        ] {
            let result = ConditionalResult {
                correlation: 17,
                decision,
            };
            let bytes = encode_settlement(&request, &result).unwrap();
            let receipt = read_settlement(&bytes).unwrap().unwrap();
            assert_eq!(receipt.result, result);
            assert!(receipt.matches(&request).unwrap());
            assert!(read_request(&bytes).unwrap().is_none());
            assert!(read_capability(&bytes).unwrap().is_none());
            assert!(read_result(&bytes, &request).unwrap().is_none());
            let ack_bytes = encode_settlement_ack(&receipt);
            let ack = read_settlement_ack(&ack_bytes).unwrap().unwrap();
            assert!(ack.matches(&request).unwrap());
            assert!(read_request(&ack_bytes).unwrap().is_none());
            assert!(read_settlement(&ack_bytes).unwrap().is_none());
            let mut changed = request.clone();
            changed.candidate.mutations.push(RecordMutation::Delete {
                kind: 1,
                key: b"another".to_vec(),
            });
            assert!(!receipt.matches(&changed).unwrap());
            assert!(!ack.matches(&changed).unwrap());
            for n in 1..bytes.len() {
                assert!(read_settlement(&bytes[..n]).is_err());
            }
            for n in 1..ack_bytes.len() {
                assert!(read_settlement_ack(&ack_bytes[..n]).is_err());
            }
            let mut duplicate = bytes.clone();
            duplicate.extend_from_slice(&bytes);
            assert!(read_settlement(&duplicate).is_err());
            let mut duplicate = ack_bytes.clone();
            duplicate.extend_from_slice(&ack_bytes);
            assert!(read_settlement_ack(&duplicate).is_err());
        }
    }

    #[test]
    fn observations_preserve_scope_and_life_and_are_distinct_from_commit_receipts() {
        let request = Observation {
            capability: cap(),
            correlation: 1,
            kind: 2,
            scope: b"original".to_vec(),
        };
        assert_eq!(
            read_observation(&encode_observation(&request).unwrap()),
            Ok(Some(request.clone()))
        );
        let result = ObservationResult {
            correlation: 1,
            result: Ok(Expected::Bytes(11_u64.to_le_bytes().to_vec())),
        };
        let bytes = encode_observed(&request, &result).unwrap();
        let decoded = read_observed(&bytes, &request).unwrap().unwrap();
        assert_eq!(
            request.observed(decoded).unwrap(),
            ObservedChain {
                kind: 2,
                scope: b"original".to_vec(),
                life: Expected::Bytes(11_u64.to_le_bytes().to_vec())
            }
        );
        let mut changed = request;
        changed.correlation += 1;
        assert!(read_observed(&bytes, &changed).is_err());
        assert_eq!(required_kinds(&statement(&[1, 4]).unwrap()), Ok(vec![1, 4]));
        assert!(statement(&[1, 1]).is_err());
    }
}
