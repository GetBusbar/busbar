// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! [`SecureString`]: text wiped on drop, held in a [`SecureVec`] (B-SDK-SECURE). The plugin ABI
//! re-exports it from `busbar_plugin_abi::secure`, so a plugin keeps no wiping text type of its own
//! (busbar-transport-webrtc's `secure.rs` was the model). The core contract keeps its own
//! `busbar_contract::secure::SecureString`; this one is the SDK's.

use std::fmt;
use std::ops::Deref;

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SecureVec;

/// Text wiped on drop: UTF-8 held in a [`SecureVec`], so growth copies and wipes, and drop wipes the
/// live bytes. Every byte it holds came in as a `str`, a `char` or checked UTF-8, so it is always
/// text. `Debug` prints the length only; there is no `Display`. Equality does not stop at the first
/// differing byte.
#[derive(Default, Clone)]
pub struct SecureString(SecureVec);

impl SecureString {
    /// Empty; allocates nothing.
    #[must_use]
    pub fn new() -> Self {
        Self(SecureVec::new())
    }

    /// An empty string with room for `n` bytes, allocated once. When that room cannot be had the
    /// string starts empty and grows as it is written, aborting on allocation failure as `String` does.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(SecureVec::with_capacity(n).unwrap_or_default())
    }

    /// Adopt `bytes` when they are UTF-8; `None` (the bytes wiped as they drop) when not.
    #[must_use]
    pub fn from_utf8(bytes: SecureVec) -> Option<Self> {
        std::str::from_utf8(bytes.as_slice()).ok()?;
        Some(Self(bytes))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only `str`, `char` and checked UTF-8 bytes are ever written, so this is always the whole text.
        std::str::from_utf8(self.0.as_slice()).unwrap_or_default()
    }

    /// The text's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The text's length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it holds no text.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The room held before the next growth.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Append `s`.
    pub fn push_str(&mut self, s: &str) {
        self.0.extend_from_slice(s.as_bytes());
    }

    /// Append `c`.
    pub fn push(&mut self, c: char) {
        let mut utf8 = [0_u8; 4];
        self.push_str(c.encode_utf8(&mut utf8));
    }

    /// Wipe the text and hold none; the block is kept.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The text's bytes, still in custody.
    #[must_use]
    pub fn into_secure_vec(self) -> SecureVec {
        self.0
    }

    /// Hand the text over as a plain `String`: the caller owns the wiping from here.
    #[must_use]
    pub fn into_string(self) -> String {
        String::from_utf8(self.0.into_vec()).unwrap_or_default()
    }
}

impl PartialEq for SecureString {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.as_bytes(), other.as_bytes());
        a.len() == b.len()
            && std::hint::black_box(a.iter().zip(b).fold(0_u8, |acc, (x, y)| acc | (x ^ y))) == 0
    }
}

impl Eq for SecureString {}

impl Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for SecureString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<&str> for SecureString {
    fn from(s: &str) -> Self {
        let mut v = Self::with_capacity(s.len());
        v.push_str(s);
        v
    }
}

/// Adopt the `String`'s block without a copy (its spare room is zeroed once, see `From<Vec<u8>>`).
impl From<String> for SecureString {
    fn from(s: String) -> Self {
        Self(SecureVec::from(s.into_bytes()))
    }
}

impl fmt::Write for SecureString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl fmt::Debug for SecureString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureString")
            .field("len", &self.0.len())
            .finish()
    }
}

impl Zeroize for SecureString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SecureString {}
