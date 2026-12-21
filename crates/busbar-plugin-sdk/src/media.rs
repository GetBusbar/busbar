// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Opaque media payload types and base64 codecs.

use base64::Engine as _;
use base64::alphabet::STANDARD as STANDARD_ALPHABET;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};

use crate::bounded::SlabBytes;

/// Encode bytes as standard base64 (RFC 4648 section 4, with `=` padding).
pub fn base64_encode(input: &[u8]) -> String {
    STANDARD.encode(input)
}

// Standard alphabet with trailing padding stripped; allow non-zero trailing bits for compatibility.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

/// Decode standard base64 (padding optional, ASCII whitespace ignored). Returns `None` on invalid input.
pub fn base64_decode(input: &str) -> Option<SlabBytes> {
    let spaced = input.bytes().any(|b| b.is_ascii_whitespace());
    let compact: std::borrow::Cow<'_, [u8]> = if spaced {
        input
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<u8>>()
            .into()
    } else {
        input.as_bytes().into()
    };
    let end = compact
        .iter()
        .rposition(|&b| b != b'=')
        .map_or(0, |i| i + 1);
    LENIENT.decode(&compact[..end]).ok().map(SlabBytes::from)
}

/// Generated image payload; `b64` and `url` may both be populated.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ImageOutput {
    pub b64: Option<String>,
    pub url: Option<String>,
    pub mime_type: Option<String>,
    pub revised_prompt: Option<String>,
    pub seed: Option<u64>,
    pub finish_reason: Option<String>,
}

#[cfg(test)]
#[path = "tests/media_tests.rs"]
mod tests;

impl std::fmt::Debug for ImageOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageOutput")
            .field("has_b64", &self.b64.is_some())
            .field("url", &"<redacted>")
            .field("mime_type", &self.mime_type)
            .field("has_revised_prompt", &self.revised_prompt.is_some())
            .field("seed", &self.seed)
            .field("finish_reason", &self.finish_reason)
            .finish()
    }
}
