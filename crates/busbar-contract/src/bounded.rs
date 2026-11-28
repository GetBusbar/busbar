// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The bounded types every other module is built out of. Every ceiling below is pinned by the

use core::fmt;

/// The most keys any scratch-backed fact map may carry.
pub const MAX_KEYS: usize = 32;

/// The most usage lines one unit may settle.
pub const MAX_USAGE_LINES: usize = 16;

/// The maximum payload size in bytes for one [`RecordBytes`](crate::kinds::RecordBytes) value.
pub const MAX_RECORD_BYTES: usize = 512;

/// The most consecutive "need more" answers a session-transport handshake may take.
pub const MAX_NEEDMORE_FRAMES: usize = 256;

/// The most upstream connections one session may pair with itself.
pub const MAX_SESSION_UPSTREAMS: usize = 8;

/// The most legs one route plan may carry.
pub const MAX_LEGS: usize = 8;

/// The most leg replies one unit may collect.
pub const MAX_LEG_REPLIES: usize = 2;

/// The per-unit scratch pad's starting size, in bytes.
pub const SCRATCH_BASE_BYTES: usize = 4 * 1024;

/// A fixed-capacity list.
///
/// The capacity is part of the type, so a bound the design states in prose is a bound the compiler
/// carries. Pushing past the capacity returns the value back to the caller rather than growing,
/// panicking or silently dropping it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundedVec<T, const N: usize> {
    items: Vec<T>,
}

impl<T, const N: usize> Default for BoundedVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> BoundedVec<T, N> {
    /// A new, empty list. Holds no allocation until something is pushed into it.
    #[must_use]
    pub fn new() -> Self {
        Self {
            items: Vec::with_capacity(0),
        }
    }

    /// The capacity this type was declared with.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// How many items the list holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Whether the list is at its declared capacity.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.items.len() >= N
    }

    /// Append an item. Errors with the item handed back unchanged when the list is already full.
    pub fn push(&mut self, item: T) -> Result<(), Overflow<T>> {
        if self.is_full() {
            return Err(Overflow { item, capacity: N });
        }
        if self.items.capacity() < N {
            self.items.reserve_exact(N - self.items.len());
        }
        self.items.push(item);
        Ok(())
    }

    /// The items, in insertion order.
    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items
    }
}

impl<T: serde::Serialize, const N: usize> serde::Serialize for BoundedVec<T, N> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.items.serialize(serializer)
    }
}

impl<T, const N: usize> IntoIterator for BoundedVec<T, N> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.into_iter()
    }
}

impl<'a, T, const N: usize> IntoIterator for &'a BoundedVec<T, N> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.items.iter()
    }
}

/// What a full [`BoundedVec`] hands back instead of growing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overflow<T> {
    /// The item that did not fit.
    pub item: T,
    /// The capacity that was reached.
    pub capacity: usize,
}

impl<T> fmt::Display for Overflow<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "bounded list is full at {} items", self.capacity)
    }
}

/// Bytes owned by a connection slab: the sdk's (`busbar_plugin_sdk::bounded`), the one owning byte handle on the
/// plugin surface.
pub use busbar_plugin_sdk::bounded::SlabBytes;

/// One value in a fact map.
///
/// Facts are evidence, never amounts and never verdicts. The value shapes are deliberately narrow:
/// a plane that wants to hand the kernel structure hands it several keys, not a nested document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactValue<'u> {
    /// A borrowed string.
    Str(&'u str),
    /// Borrowed bytes.
    Bytes(&'u [u8]),
    /// A whole number.
    Int(i64),
    /// A flag.
    Bool(bool),
}

/// A fixed-capacity map of borrowed keys and fact values.
///
/// A write replaces an existing key or occupies a free slot. The map stores at most
/// [`MAX_KEYS`] entries whose strings and bytes borrow the scratch pad.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts<'u> {
    entries: [Option<(&'u str, FactValue<'u>)>; MAX_KEYS],
    len: usize,
}

impl Default for Facts<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'u> Facts<'u> {
    /// An empty map.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_KEYS],
            len: 0,
        }
    }

    /// How many keys are set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no key is set.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Set a key, replacing any earlier value for it. Errors with [`FactsExhausted`] when the map
    pub fn set(&mut self, key: &'u str, value: FactValue<'u>) -> Result<(), FactsExhausted> {
        for (k, v) in self.entries.iter_mut().take(self.len).flatten() {
            if *k == key {
                *v = value;
                return Ok(());
            }
        }
        if self.len == MAX_KEYS {
            return Err(FactsExhausted { capacity: MAX_KEYS });
        }
        self.entries[self.len] = Some((key, value));
        self.len += 1;
        Ok(())
    }

    /// Read a key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<FactValue<'u>> {
        self.entries
            .iter()
            .take(self.len)
            .flatten()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| *v)
    }

    /// Every key and value, in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&'u str, FactValue<'u>)> + '_ {
        self.entries.iter().take(self.len).flatten().copied()
    }
}

/// The fact map is at its declared key ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FactsExhausted {
    /// The ceiling that was reached.
    pub capacity: usize,
}

impl fmt::Display for FactsExhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "fact map is full at {} keys", self.capacity)
    }
}

impl std::error::Error for FactsExhausted {}

/// Metric labels for one unit.
///
/// A borrowed, bounded key/value view. Labels are cardinality-bounded on purpose: an unbounded
/// label set is an unbounded time series, and that is an operational outage, not a metric.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Labels<'u> {
    entries: Facts<'u>,
}

impl<'u> Labels<'u> {
    /// An empty label set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Facts::new(),
        }
    }

    /// Set a label. Errors with [`FactsExhausted`] at the key ceiling.
    pub fn set(&mut self, key: &'u str, value: &'u str) -> Result<(), FactsExhausted> {
        self.entries.set(key, FactValue::Str(value))
    }

    /// Read a label.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'u str> {
        match self.entries.get(key) {
            Some(FactValue::Str(s)) => Some(s),
            _ => None,
        }
    }

    /// Every label.
    pub fn iter(&self) -> impl Iterator<Item = (&'u str, FactValue<'u>)> + '_ {
        self.entries.iter()
    }
}

/// A half-open byte range inside a scanned prefix.
pub use busbar_plugin_sdk::count::json_span::Span;
