// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Logical conditional record publication. The guest names no physical key or operation id.

use core::fmt;

use crate::abi::sdk::wipe::wipe_bytes;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_conditional_payloads() {
        let payload = vec![211, 212, 213, 214, 215, 216, 217, 218];
        let life = Expected::Bytes(payload.clone());
        let candidate = ConditionalCandidate {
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
                    life,
                    content: payload.clone(),
                },
                ChainMutation::Drop {
                    kind: 6,
                    scope: payload,
                    life: Expected::Absent,
                },
            ],
        };

        for shown in [format!("{candidate:?}"), format!("{candidate:#?}")] {
            assert!(shown.contains("<redacted>"), "{shown}");
            assert!(!shown.contains("211"), "{shown}");
        }

        let shown = format!("{candidate:?}");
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
}
