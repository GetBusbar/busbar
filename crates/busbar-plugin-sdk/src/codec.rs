// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Feature `codec` (S2): the byte codecs plugins hand-roll, once in the SDK. Base64 (RFC 4648, standard
//! and URL-safe), lowercase hex, RFC 3986 percent-encoding over the unreserved set, the
//! `application/x-www-form-urlencoded` serializer, strict and lossy percent-decoding, and a PEM body
//! reader. Every decoder writes into a [`SecureVec`] (decoded bytes are often a secret: a key, a code, a
//! token); a plugin that holds no secret reads the slice or calls `into_vec`. Off by default and out of
//! `host`; its one third-party crate is `base64`, which `host` and `net` bring in too. No record, no
//! fingerprint, no wire.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use base64::engine::{Config as _, DecodePaddingMode};

use crate::secure::SecureVec;

/// URL-safe base64: written without padding, read with or without it (RFC 7515 and RFC 7636 write none;
/// some peers pad).
const URL_SAFE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Decode `input` with `engine` into a wiped buffer sized once.
fn decode_with(engine: &GeneralPurpose, input: &[u8]) -> Option<SecureVec> {
    let mut out = SecureVec::zeroed(base64::decoded_len_estimate(input.len()));
    let len = engine.decode_slice(input, &mut out).ok()?;
    out.truncate(len);
    Some(out)
}

/// Append `input` as `engine` writes it, straight into `out`: a token part leaves no copy in a scratch block.
fn push_encoded(engine: &GeneralPurpose, out: &mut String, input: &[u8]) {
    let mut text = core::mem::take(out).into_bytes();
    let at = text.len();
    let len = base64::encoded_len(input.len(), engine.config().encode_padding());
    text.resize(at + len.expect("base64 text fits in memory"), 0);
    engine
        .encode_slice(input, &mut text[at..])
        .expect("the room is the encoded length");
    *out = String::from_utf8(text).expect("base64 is ASCII");
}

/// Append `input` as standard, padded base64 (RFC 4648 section 4).
pub fn push_base64(out: &mut String, input: &[u8]) {
    push_encoded(&STANDARD, out, input);
}

/// `input` as standard, padded base64 (RFC 4648 section 4).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    STANDARD.encode(input)
}

/// Standard, padded base64 decoded; `None` for a byte outside the alphabet, missing or non-canonical
/// padding, non-zero trailing bits or any whitespace.
#[must_use]
pub fn base64_decode(input: &[u8]) -> Option<SecureVec> {
    decode_with(&STANDARD, input)
}

/// Append `input` as URL-safe base64 without padding (RFC 4648 section 5).
pub fn push_base64url(out: &mut String, input: &[u8]) {
    push_encoded(&URL_SAFE, out, input);
}

/// `input` as URL-safe base64 without padding (RFC 4648 section 5).
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    URL_SAFE.encode(input)
}

/// URL-safe base64 decoded, padded or not; `None` for a byte outside the alphabet or non-zero trailing bits.
#[must_use]
pub fn base64url_decode(input: &[u8]) -> Option<SecureVec> {
    decode_with(&URL_SAFE, input)
}

/// Append `input` as lowercase hex.
pub fn push_hex_lower(out: &mut String, input: &[u8]) {
    out.reserve(input.len() * 2);
    for &b in input {
        out.push(char::from(HEX_LOWER[usize::from(b >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(b & 0x0f)]));
    }
}

/// `input` as lowercase hex.
#[must_use]
pub fn hex_lower(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    push_hex_lower(&mut out, input);
    out
}

/// The value of one hex digit, either case.
fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Hex (either case, an even count of digits, nothing else) decoded.
#[must_use]
pub fn hex_decode(input: &[u8]) -> Option<SecureVec> {
    let (pairs, odd) = input.as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    let mut out = SecureVec::zeroed(pairs.len());
    for (to, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *to = (hex_value(hi)? << 4) | hex_value(lo)?;
    }
    Some(out)
}

/// A byte of RFC 3986's unreserved set: `A-Z a-z 0-9 - . _ ~`.
fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Append `b` as `%XX`, uppercase hex.
fn push_escape(out: &mut String, b: u8) {
    out.push('%');
    out.push(char::from(HEX_UPPER[usize::from(b >> 4)]));
    out.push(char::from(HEX_UPPER[usize::from(b & 0x0f)]));
}

/// Append `input` percent-encoded: a byte of the unreserved set (`A-Z a-z 0-9 - . _ ~`) or of `keep` as
/// itself, every other byte as `%XX` in uppercase hex. `keep` empty is a query or form value (an
/// authorize URL's query); `b"/"` is a signed request's canonical path.
pub fn push_percent_encoded(out: &mut String, input: &[u8], keep: &[u8]) {
    for &b in input {
        if unreserved(b) || keep.contains(&b) {
            out.push(char::from(b));
        } else {
            push_escape(out, b);
        }
    }
}

/// `input` percent-encoded over the unreserved set ([`push_percent_encoded`] with nothing else kept).
#[must_use]
pub fn percent_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    push_percent_encoded(&mut out, input, b"");
    out
}

/// Append `input` as an `application/x-www-form-urlencoded` name or value (the WHATWG URL serializer,
/// `url::form_urlencoded::byte_serialize`): `A-Z a-z 0-9 * - . _` as themselves, space as `+`, every other
/// byte as `%XX` in uppercase hex.
pub fn push_form_urlencoded(out: &mut String, input: &[u8]) {
    for &b in input {
        match b {
            b' ' => out.push('+'),
            b if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') => {
                out.push(char::from(b));
            }
            b => push_escape(out, b),
        }
    }
}

/// [`push_form_urlencoded`] into a new `String`.
#[must_use]
pub fn form_urlencode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    push_form_urlencoded(&mut out, input);
    out
}

/// Percent-decode `input`, `+` as a space when `plus_as_space` (a form or query component). With
/// `strict`, a `%` not followed by two hex digits is `None`; without, it stays a literal `%` (WHATWG).
fn decode_percent(input: &[u8], plus_as_space: bool, strict: bool) -> Option<SecureVec> {
    let mut out = SecureVec::zeroed(input.len());
    let mut len = 0;
    let mut i = 0;
    while let Some(&b) = input.get(i) {
        let (byte, step) = match b {
            b'+' if plus_as_space => (b' ', 1),
            b'%' => match (
                input.get(i + 1).copied().and_then(hex_value),
                input.get(i + 2).copied().and_then(hex_value),
            ) {
                (Some(hi), Some(lo)) => ((hi << 4) | lo, 3),
                _ if strict => return None,
                _ => (b'%', 1),
            },
            b => (b, 1),
        };
        out[len] = byte;
        len += 1;
        i += step;
    }
    out.truncate(len);
    Some(out)
}

/// Strict percent-decoding: every `%` opens two hex digits, else `None`; `+` is a space when
/// `plus_as_space`. The bytes are not checked as UTF-8.
#[must_use]
pub fn percent_decode(input: &[u8], plus_as_space: bool) -> Option<SecureVec> {
    decode_percent(input, plus_as_space, true)
}

/// Lossy percent-decoding (WHATWG): a `%` that does not open two hex digits stays a literal `%`; `+` is a
/// space when `plus_as_space`.
#[must_use]
pub fn percent_decode_lossy(input: &[u8], plus_as_space: bool) -> SecureVec {
    decode_percent(input, plus_as_space, false).unwrap_or_default()
}

/// The DER of a PEM block labelled `label` (`-----BEGIN <label>-----`, base64 lines, `-----END
/// <label>-----`): the text trimmed, its first and last lines exactly the armor, no other armor line
/// between, whitespace in the body ignored, the body non-empty standard base64. `None` otherwise (a bare
/// base64 body included: decode that with [`base64_decode`]).
#[must_use]
pub fn pem_body(pem: &str, label: &str) -> Option<SecureVec> {
    let mut lines = pem.trim().lines().map(str::trim);
    let begin = lines
        .next()?
        .strip_prefix("-----BEGIN ")?
        .strip_suffix("-----")?;
    let end = lines
        .next_back()?
        .strip_prefix("-----END ")?
        .strip_suffix("-----")?;
    if begin != label || end != label {
        return None;
    }
    let mut body = SecureVec::new();
    for line in lines {
        if line.starts_with("-----") {
            return None;
        }
        for b in line.bytes().filter(|b| !b.is_ascii_whitespace()) {
            body.push(b).ok()?;
        }
    }
    if body.is_empty() {
        return None;
    }
    base64_decode(&body)
}
