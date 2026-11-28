// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one owning byte handle on the plugin surface (`SlabBytes`), moved from busbar-contract `bounded`, which
//! re-exports it.

/// Bytes owned by a connection slab.
///
/// Frames arrive from a transport and outlive the scratch-pad reset that happens between relayed
/// frames, so they cannot borrow the pad. This is the one owning byte handle on the plugin surface, and
/// it is deliberately a plain shared slice rather than the banned reference-counted buffer type:
/// it can be cloned cheaply but it carries no writable view and no split-off cursor.
#[derive(Clone, Eq)]
pub struct SlabBytes {
    buf: std::sync::Arc<[u8]>,
    start: usize,
    end: usize,
}

impl PartialEq for SlabBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl std::fmt::Debug for SlabBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("SlabBytes")
            .field(&self.as_slice())
            .finish()
    }
}

impl SlabBytes {
    /// Take a whole slab.
    #[must_use]
    pub fn new(buf: std::sync::Arc<[u8]>) -> Self {
        let end = buf.len();
        Self { buf, start: 0, end }
    }

    /// Take a window of a slab, clamped to the slab's own bounds.
    #[must_use]
    pub fn window(buf: std::sync::Arc<[u8]>, start: usize, end: usize) -> Self {
        let len = buf.len();
        let start = start.min(len);
        let end = end.clamp(start, len);
        Self { buf, start, end }
    }

    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    /// How many bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }
}

/// An empty slab.
impl Default for SlabBytes {
    fn default() -> Self {
        Self::new(std::sync::Arc::from(&[][..]))
    }
}

/// Take an owned buffer as a whole slab. The bytes are moved into one shared allocation (a copy
impl From<Vec<u8>> for SlabBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self::new(std::sync::Arc::from(bytes))
    }
}

/// Take an owned string's bytes as a whole slab (the same copy as an owned buffer).
impl From<String> for SlabBytes {
    fn from(text: String) -> Self {
        Self::from(text.into_bytes())
    }
}

/// Copy a borrowed slice into a whole slab.
impl From<&[u8]> for SlabBytes {
    fn from(bytes: &[u8]) -> Self {
        Self::new(std::sync::Arc::from(bytes))
    }
}

/// The slab reads as the byte slice it windows, so a caller hands `&slab` wherever `&[u8]` is
impl std::ops::Deref for SlabBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// The slab as a byte slice, for a host that adopts it as the owner of its own buffer type without
impl AsRef<[u8]> for SlabBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}
#[cfg(test)]
mod slab_tests {
    use super::SlabBytes;
    use std::sync::Arc;

    #[test]
    fn equality_and_debug_use_only_the_visible_bytes() {
        let buffer = Arc::<[u8]>::from([17, 2, 3, 91]);
        let window = SlabBytes::window(Arc::clone(&buffer), 1, 3);
        let whole = SlabBytes::from(vec![2, 3]);
        assert_eq!(window, whole);
        assert_ne!(window, SlabBytes::new(Arc::clone(&buffer)));
        assert_eq!(format!("{window:?}"), format!("{whole:?}"));
        assert_eq!(SlabBytes::window(buffer, 100, 100), SlabBytes::default());
    }
}
