// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The extension list of a statement or a call.
//!
//! Statement extension entries contain a little-endian `u16` key length, the UTF-8 key,
//! a little-endian `u32` value length, and the value bytes. The writers and the strict lookup are
//! defined here, moved out of the old plugin interface folder `abi/` (`abi::mechanism::extensions`);
//! the readers are the artifact metadata crate's, re-exported.

pub use busbar_artifact_verifier::metadata::extensions::*;

/// Encode entries in order, skipping entries whose key or value length exceeds its wire width.
#[must_use]
pub fn encode(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(&mut out, entries);
    out
}

/// [`encode`], appended to `out`: no buffer of its own.
pub fn encode_into(out: &mut Vec<u8>, entries: &[(&str, &[u8])]) {
    for (key, value) in entries {
        let (Ok(k), Ok(v)) = (u16::try_from(key.len()), u32::try_from(value.len())) else {
            continue;
        };
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&v.to_le_bytes());
        out.extend_from_slice(value);
    }
}

/// The length of the one entry `key` and `value` encode to.
#[must_use]
pub const fn entry_len(key: &str, value: &[u8]) -> usize {
    2 + key.len() + 4 + value.len()
}

/// A strict lookup requires complete framing and at most one entry for its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// The blob's framing is incomplete.
    Truncated,
    /// The key appears more than once.
    Duplicate,
}

/// Read one unique entry, rejecting malformed framing anywhere in the blob.
/// Repeated unrelated keys remain the owning feature's responsibility.
pub fn unique<'a>(blob: &'a [u8], key: &str) -> Result<Option<&'a [u8]>, LookupError> {
    let mut read = 0usize;
    let mut found = None;
    for (name, value) in entries(blob) {
        read += 6 + name.len() + value.len();
        if name == key.as_bytes() && found.replace(value).is_some() {
            return Err(LookupError::Duplicate);
        }
    }
    if read != blob.len() {
        return Err(LookupError::Truncated);
    }
    Ok(found)
}
