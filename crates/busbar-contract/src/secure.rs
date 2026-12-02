// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CORE WIPING BUFFER (TRANSPORT-TLS §2.0). Both legs queue credential-bearing bytes (request
//! heads with the injected `Authorization`, reply heads and bodies) in buffers that must not keep
//! what they release. [`SecureVec`] is a byte queue whose consumed prefix is wiped as it is
//! consumed, whose growth never reallocates live bytes in place, and whose allocation is
//! volatile-wiped before it is freed.
//!
//! Rules: (1) [`SecureVec::consume`] wipes `[head, head + n)` and advances `head`; nothing moves.
//! (2) Compaction only when new bytes do not fit after `end` and at least half the used span is
//! consumed; growth copies only `[head, end)` into a fresh zeroed block. (3) The read surface is
//! `[head, end)` only ([`SecureVec::as_slice`], `Deref` to `[u8]`); `Clone` copies the live bytes into a new
//! `SecureVec`; no `PartialEq`, and `Debug` prints the length. (4) No `realloc` of live bytes. (5) Hot wipes are a plain fill; the
//! volatile wipe runs on the free path and when a read loan is abandoned.
//!
//! SECURE-TYPES (core #164): the zeroize crate's wiping wrapper is banned in our code (LR-094). Secret memory
//! lives in one of three types, each built on the `zeroize` crate (`Zeroize` does the volatile
//! wipe; `ZeroizeOnDrop` marks that drop runs it) and none of which hands out a growable
//! `&mut Vec` or `&mut String`: [`SecureVec`] (secret bytes, fixed or growing), [`SecureString`]
//! (secret text) and [`SecureArray`] (fixed keys, seeds, digests). Growth always moves the live
//! bytes into a fresh block and wipes the old one. `Debug` prints the length only. The
//! connector's per-thread scratch slots over [`SecureVec`] live in
//! `busbar_core_connector::secure_vec`.

#![forbid(unsafe_code)]

use std::fmt;
#[cfg(test)]
use std::io;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(any(test, feature = "test-support"))]
pub use busbar_plugin_sdk::secure::{moved_bytes, refuse_growth, wipe_counts};
pub use busbar_plugin_sdk::secure::{Overflow, SecureVec, Tail};

// The custody JSON tree: every settings bag core holds (DES-SECURE-JSON).
mod json_tree;
pub use json_tree::{
    Duplicates, JsonRefused, Kind as JsonKind, SecretText, SecureJson, Slot as SecureJsonSlot,
    View as SecureJsonView,
};
mod yaml_guard;
pub use yaml_guard::SecureYaml;

/// Secret text: a `String` that never hands out `&mut String`, so it grows only through
/// [`SecureString::push_str`], which moves the text into a fresh block and wipes the old one.
/// Drop wipes the live text (adoption scrubbed the spare). `Debug` prints the length; there is no `Display`. Equality is
/// constant-time. `Clone` makes another `SecureString` (exact capacity), so no copy escapes custody.
#[derive(Default)]
pub struct SecureString(String);

impl SecureString {
    /// Empty; allocates nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self(String::new())
    }

    /// Empty, with room for `n` bytes before the first growth.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(String::with_capacity(n))
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Append `text`. When it does not fit, the held text moves into a fresh block of at least
    /// twice the capacity and the old block is wiped before it is freed. Both copies are
    /// character by character, never `memcpy`.
    ///
    /// # Panics
    /// When the length overflows `usize` (as `String` growth does).
    pub fn push_str(&mut self, text: &str) {
        let len = self
            .0
            .len()
            .checked_add(text.len())
            .expect("secure text length");
        if len > self.0.capacity() {
            let mut next = String::with_capacity(len.max(self.0.capacity().saturating_mul(2)));
            push_chars(&mut next, &self.0);
            // Only `len` was ever written in the old block (adoption scrubbed its spare).
            let mut old = std::mem::replace(&mut self.0, next);
            old.as_mut_str().zeroize();
        }
        push_chars(&mut self.0, text);
    }

    /// Append one character.
    pub fn push(&mut self, c: char) {
        self.push_str(c.encode_utf8(&mut [0; 4]));
    }

    /// Cut the text to its first `n` bytes, wiping the bytes cut away before they leave the text. `n` at or past
    /// the end changes nothing.
    ///
    /// # Panics
    /// When `n` is not on a character boundary (as `String::truncate`).
    pub fn truncate(&mut self, n: usize) {
        if n >= self.0.len() {
            return;
        }
        assert!(
            self.0.is_char_boundary(n),
            "secure text cut inside a character"
        );
        self.0[n..].zeroize();
        self.0.truncate(n);
    }

    /// Text formatted straight into custody (the `format!` replacement): every growth on the way
    /// wipes the block it leaves.
    #[must_use]
    pub fn from_args(args: fmt::Arguments<'_>) -> Self {
        let mut s = Self::new();
        if let Some(text) = args.as_str() {
            s.push_str(text);
        } else {
            let _ = fmt::Write::write_fmt(&mut s, args);
        }
        s
    }

    /// The text as a plain `String`, without a copy. ONLY to hand it to another owner that wipes
    /// it (a field of a self-wiping struct): the `String` itself wipes nothing.
    #[must_use]
    pub fn into_string(mut self) -> String {
        std::mem::take(&mut self.0)
    }

    /// The room held before the next growth.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// The text's bytes, without a copy, still in custody.
    #[must_use]
    pub fn into_bytes(mut self) -> SecureVec {
        SecureVec::from(std::mem::take(&mut self.0).into_bytes())
    }
}

/// Adopt `s` without a copy. Its spare capacity is volatile-wiped once (bytes a caller truncated
/// away), so drop and growth need wipe only `len`. Adopt only text built at its final size: a
/// `String` that grew before adoption already freed its old blocks unwiped (build it with
/// [`SecureString::from_args`] or `push_str` instead).
impl From<String> for SecureString {
    fn from(s: String) -> Self {
        if s.len() == s.capacity() {
            return Self(s);
        }
        let mut v = s.into_bytes();
        v.spare_capacity_mut().zeroize();
        Self(String::from_utf8(v).expect("adopted text stays UTF-8"))
    }
}

/// One exact copy of `s`.
impl From<&str> for SecureString {
    fn from(s: &str) -> Self {
        let mut text = String::with_capacity(s.len());
        push_chars(&mut text, s);
        Self(text)
    }
}

/// Append `text` to `into`, which already has the room, one character at a time and never through
/// `memcpy`, so no secret is left in a vector register (see [`busbar_plugin_sdk::secure::copy_bytes`]): an ASCII
/// character is one byte store, a wider one at most four. Safe code cannot copy bytes into a `String`
/// without revalidating them, so the loop is over characters; `black_box` keeps it from becoming a
/// `memcpy` or a vector loop.
fn push_chars(into: &mut String, text: &str) {
    debug_assert!(
        into.capacity() - into.len() >= text.len(),
        "the room is made first"
    );
    for c in text.chars() {
        into.push(std::hint::black_box(c));
    }
}

impl Clone for SecureString {
    fn clone(&self) -> Self {
        Self::from(self.as_str())
    }
}

impl std::ops::Deref for SecureString {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for SecureString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq for SecureString {
    fn eq(&self, other: &Self) -> bool {
        crate::redacted::constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecureString {}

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

/// What a serialized [`SecureString`] holds in place of its text.
pub const SERIALIZED_MARKER: &str = "<redacted>";

/// The fixed marker, never the text: serde cannot carry a secret out (a stored secret is written
/// from its bytes by the store, not through serde).
impl serde::Serialize for SecureString {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(SERIALIZED_MARKER)
    }
}

/// A plain string, adopted without a copy. The marker is ordinary text here (a config scalar or a
/// settings key may be spelled that way); a position that holds a secret refuses it with
/// [`SecureString::is_serialized_marker`].
impl<'de> serde::Deserialize<'de> for SecureString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <String as serde::Deserialize>::deserialize(d).map(Self::from)
    }
}

impl SecureString {
    /// Whether this is the fixed marker a serialized secret holds in place of its text: a secret
    /// position that reads it back refuses it, so it never becomes the secret.
    #[must_use]
    pub fn is_serialized_marker(&self) -> bool {
        self.as_str() == SERIALIZED_MARKER
    }
}

impl Zeroize for SecureString {
    /// Volatile-wipe the text (only `len` was ever written) and hold none; the block is kept.
    fn zeroize(&mut self) {
        self.0.as_mut_str().zeroize();
        self.0.clear();
    }
}

impl Drop for SecureString {
    fn drop(&mut self) {
        self.0.as_mut_str().zeroize();
    }
}

impl ZeroizeOnDrop for SecureString {}

/// A fixed-size secret (a key, a seed, a digest, a MAC). It never grows and is wiped on drop. No
/// `Clone`, no `Copy`: `*a` copies the array out, and only where the code means to.
#[repr(transparent)]
pub struct SecureArray<const N: usize>([u8; N]);

impl<const N: usize> SecureArray<N> {
    /// All zero.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> Default for SecureArray<N> {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl<const N: usize> From<[u8; N]> for SecureArray<N> {
    fn from(a: [u8; N]) -> Self {
        Self(a)
    }
}

impl<const N: usize> std::ops::Deref for SecureArray<N> {
    type Target = [u8; N];
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> std::ops::DerefMut for SecureArray<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SecureArray<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> PartialEq for SecureArray<N> {
    fn eq(&self, other: &Self) -> bool {
        crate::redacted::constant_time_eq(&self.0, &other.0)
    }
}

impl<const N: usize> Eq for SecureArray<N> {}

impl<const N: usize> fmt::Debug for SecureArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureArray").field("len", &N).finish()
    }
}

impl<const N: usize> Zeroize for SecureArray<N> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> Drop for SecureArray<N> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<const N: usize> ZeroizeOnDrop for SecureArray<N> {}
/// THE FREE-PATH WIPE of bytes held outside a `Secure*` type: volatile-zero every byte of
/// `bytes`, so no write is elided before the block is freed or handed on. The length is kept. A
/// `Vec<u8>` whose spare capacity also held secret bytes wipes with
/// [`crate::abi::sdk::wipe::wipe_bytes`].
pub fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Volatile-zero `text`'s whole allocation (its spare capacity too) and empty it. The allocation
/// is kept.
pub fn wipe_string(text: &mut String) {
    text.zeroize();
}

/// The hex digits a `\u00XX` escape spells, one static byte each, so an escape is written from
/// static memory and never staged on the stack.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// Append `text` to `out` as one JSON string, quotes included, escaped STRAIGHT INTO CUSTODY.
///
/// The secret escaper. A general JSON encoder may stage the bytes it escapes in its own buffers
/// (sonic-rs `format_string` copies the last short chunk of a string into an unwiped stack
/// temporary for its SIMD loads), so a secret serialised that way leaves a copy behind. Here each
/// run of plain bytes is copied from `text` into `out` and each escape is written from static
/// memory: no byte of `text` is held anywhere but `out`. `out` grows by copy-and-wipe.
///
/// `"`, `\` and the control characters below 0x20 are escaped (the short forms where JSON has
/// them); everything else, multi-byte UTF-8 included, is written as is.
///
/// # Errors
/// [`Overflow`] when `out` cannot grow; what was written stays in `out` (and is wiped with it).
pub fn push_json_string(out: &mut SecureVec, text: &str) -> Result<(), Overflow> {
    let bytes = text.as_bytes();
    out.extend(b"\"")?;
    let mut run = 0;
    for (at, &b) in bytes.iter().enumerate() {
        let short: Option<&'static [u8]> = match b {
            b'"' => Some(&b"\\\""[..]),
            b'\\' => Some(&b"\\\\"[..]),
            b'\n' => Some(&b"\\n"[..]),
            b'\r' => Some(&b"\\r"[..]),
            b'\t' => Some(&b"\\t"[..]),
            0x08 => Some(&b"\\b"[..]),
            0x0c => Some(&b"\\f"[..]),
            0x00..=0x1f => Some(&b"\\u00"[..]),
            _ => None,
        };
        let Some(escape) = short else {
            continue;
        };
        out.extend(&bytes[run..at])?;
        out.extend(escape)?;
        if escape.len() == 4 {
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0f);
            out.extend(&HEX[hi..=hi])?;
            out.extend(&HEX[lo..=lo])?;
        }
        run = at + 1;
    }
    out.extend(&bytes[run..])?;
    out.extend(b"\"")
}

/// The four hex digits of a `\uXXXX` escape at `raw[at..at + 4]`.
fn hex4(raw: &[u8], at: usize) -> Option<u32> {
    let digits = raw.get(at..at + 4)?;
    let mut n = 0u32;
    for d in digits {
        n = (n << 4) | char::from(*d).to_digit(16)?;
    }
    Some(n)
}

/// Decode the JSON string token `raw` (its quotes included, escapes as written) into `out`, the
/// inverse of [`push_json_string`] and with the same custody: plain runs are copied from `raw`
/// into `out`, and a `\uXXXX` character is encoded in a four-byte stack cell that is wiped before
/// the next byte is read. `None` when `raw` is not one well-formed JSON string (a missing quote,
/// a raw control character, a bad or lone-surrogate escape, bytes after the closing quote) or
/// `out` cannot grow; `out` may then hold a prefix (it is wiped with `out`).
///
/// The caller checks UTF-8; this reads the bytes JSON gives meaning to.
#[must_use]
pub fn decode_json_string(raw: &[u8], out: &mut SecureVec) -> Option<()> {
    let body = raw.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    let mut i = 0;
    let mut run = 0;
    while i < body.len() {
        match body[i] {
            b'\\' => {
                out.extend(&body[run..i]).ok()?;
                let short: &'static [u8] = match *body.get(i + 1)? {
                    b'"' => &b"\""[..],
                    b'\\' => &b"\\"[..],
                    b'/' => &b"/"[..],
                    b'b' => &b"\x08"[..],
                    b'f' => &b"\x0c"[..],
                    b'n' => &b"\n"[..],
                    b'r' => &b"\r"[..],
                    b't' => &b"\t"[..],
                    b'u' => &b""[..],
                    _ => return None,
                };
                if short.is_empty() {
                    let first = hex4(body, i + 2)?;
                    let (code, used) = match first {
                        0xD800..=0xDBFF => {
                            if body.get(i + 6..i + 8)? != b"\\u" {
                                return None;
                            }
                            let second = hex4(body, i + 8)?;
                            if !(0xDC00..=0xDFFF).contains(&second) {
                                return None;
                            }
                            (0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00), 12)
                        }
                        0xDC00..=0xDFFF => return None,
                        _ => (first, 6),
                    };
                    let c = char::from_u32(code)?;
                    let mut cell = [0u8; 4];
                    let wrote = out.extend(c.encode_utf8(&mut cell).as_bytes());
                    cell.zeroize();
                    wrote.ok()?;
                    i += used;
                } else {
                    out.extend(short).ok()?;
                    i += 2;
                }
                run = i;
            }
            b'"' | 0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
    out.extend(&body[run..]).ok()
}

#[cfg(test)]
#[path = "tests/secure_tests.rs"]
mod tests;
