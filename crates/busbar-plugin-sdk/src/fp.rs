// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire fingerprints (SDK-CRATE-DESIGN §4): each is the FNV-1a 64 of one canonical contract section, the
//! language-neutral C file `include/busbar/<section>.h` this crate ships ([`fp_text`]: every byte but ASCII
//! whitespace). The abi-canon renderer writes the sections from this crate's `mechanism!`, `vocab!` and `kind!`
//! blocks and its test holds the files equal to that rendering, so a contract change moves its section and
//! its fingerprint, while a Rust-only change (a trait, argument or module renamed, a doc comment, `async`, a
//! lifetime) moves neither. A C, Go or JS plugin recomputes every fingerprint from the header alone.
//!
//! [`GENERIC_FP`] is the generic part every kind speaks (identity, describe, settings, lifecycle and the
//! call / record / answer mechanism); [`KIND_FP`] one kind's calls, records, tags and constants;
//! [`KIND_ADDITIONS_FP`] a kind's ADDED items; the shared vocabularies are in the generic section (one alphabet). [`fp`] and [`fp_parts`] are
//! the token hashes other pins restate (busbar-crypto's contract pin).

const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const PRIME: u64 = 0x0000_0100_0000_01b3;

/// The fingerprint of one text.
pub const fn fp(bytes: &[u8]) -> u64 {
    fold(OFFSET, bytes)
}
/// The fingerprint of one canonical contract section (`include/busbar/<section>.h`, SDK-CRATE-DESIGN §4):
/// FNV-1a 64 over the file's bytes, ASCII whitespace (space, tab, LF, FF, CR) skipped and nothing else, so a
/// plugin in any language recomputes every fingerprint from the header files alone.
pub const fn fp_text(bytes: &[u8]) -> u64 {
    let mut hash = OFFSET;
    let mut i = 0;
    while i < bytes.len() {
        if !is_space(bytes[i]) {
            hash = (hash ^ bytes[i] as u64).wrapping_mul(PRIME);
        }
        i += 1;
    }
    hash
}
/// The fingerprint of several texts, each separated from the next (so `["ab", "c"]` is not `["a", "bc"]`).
pub const fn fp_parts(parts: &[&[u8]]) -> u64 {
    let mut hash = OFFSET;
    let mut p = 0;
    while p < parts.len() {
        if p > 0 {
            hash = separate(hash);
        }
        hash = fold(hash, parts[p]);
        p += 1;
    }
    hash
}
/// The canonical contract sections this crate ships (`include/busbar/<section>.h`), byte for byte.
pub mod section {
    pub const GENERIC: &str = include_str!("../include/busbar/generic.h");
    pub const STORE: &str = include_str!("../include/busbar/store.h");
    pub const STORE_ADDED: &str = include_str!("../include/busbar/store.added.h");
    pub const SECRET: &str = include_str!("../include/busbar/secret.h");
    pub const SECRET_ADDED: &str = include_str!("../include/busbar/secret.added.h");
    pub const AUTH: &str = include_str!("../include/busbar/auth.h");
    pub const AUTH_ADDED: &str = include_str!("../include/busbar/auth.added.h");
    pub const HOOK: &str = include_str!("../include/busbar/hook.h");
    pub const HOOK_ADDED: &str = include_str!("../include/busbar/hook.added.h");
    pub const EXPORT: &str = include_str!("../include/busbar/export.h");
    pub const EXPORT_ADDED: &str = include_str!("../include/busbar/export.added.h");
    pub const PLANE: &str = include_str!("../include/busbar/plane.h");
    pub const PLANE_ADDED: &str = include_str!("../include/busbar/plane.added.h");
    pub const TRANSPORT: &str = include_str!("../include/busbar/transport.h");
    pub const TRANSPORT_ADDED: &str = include_str!("../include/busbar/transport.added.h");
}

/// The generic contract's fingerprint: identity, describe, settings, lifecycle
/// and the call / record / answer mechanism, the same for every kind. It holds no kind's items.
pub const GENERIC_FP: u64 = fp_text(section::GENERIC.as_bytes());

// One const per section, so each is evaluated on its own.
const STORE_FP: u64 = fp_text(section::STORE.as_bytes());
const SECRET_FP: u64 = fp_text(section::SECRET.as_bytes());
const AUTH_FP: u64 = fp_text(section::AUTH.as_bytes());
const HOOK_FP: u64 = fp_text(section::HOOK.as_bytes());
const EXPORT_FP: u64 = fp_text(section::EXPORT.as_bytes());
const PLANE_FP: u64 = fp_text(section::PLANE.as_bytes());
const TRANSPORT_FP: u64 = fp_text(section::TRANSPORT.as_bytes());
const STORE_ADDED_FP: u64 = fp_text(section::STORE_ADDED.as_bytes());
const SECRET_ADDED_FP: u64 = fp_text(section::SECRET_ADDED.as_bytes());
const AUTH_ADDED_FP: u64 = fp_text(section::AUTH_ADDED.as_bytes());
const HOOK_ADDED_FP: u64 = fp_text(section::HOOK_ADDED.as_bytes());
const EXPORT_ADDED_FP: u64 = fp_text(section::EXPORT_ADDED.as_bytes());
const PLANE_ADDED_FP: u64 = fp_text(section::PLANE_ADDED.as_bytes());
const TRANSPORT_ADDED_FP: u64 = fp_text(section::TRANSPORT_ADDED.as_bytes());

/// Each kind's fingerprint, by kind code (`KindCode as usize`; index 0 is no kind): its section's FNV. This is
/// what `<kind>::FP` is and what a stamp carries for the kind.
pub const KIND_FP: [u64; 8] = [
    0,
    STORE_FP,
    SECRET_FP,
    AUTH_FP,
    HOOK_FP,
    EXPORT_FP,
    PLANE_FP,
    TRANSPORT_FP,
];
/// Each kind's additions hash (row 24 A), by kind code: its `.added` section's FNV (`<kind>::ADDITIONS_FP`).
pub const KIND_ADDITIONS_FP: [u64; 8] = [
    0,
    STORE_ADDED_FP,
    SECRET_ADDED_FP,
    AUTH_ADDED_FP,
    HOOK_ADDED_FP,
    EXPORT_ADDED_FP,
    PLANE_ADDED_FP,
    TRANSPORT_ADDED_FP,
];

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0C' | b'\r')
}

/// The index after any whitespace at `i`.
const fn skip_space(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && is_space(bytes[i]) {
        i += 1;
    }
    i
}

/// If a doc attribute as `stringify!` spells a comment (`#[doc = "..."]`, with any spacing, the string
/// plain or raw) starts at `i`, the index after its closing `]`; otherwise `i`.
const fn skip_doc(bytes: &[u8], i: usize) -> usize {
    if i >= bytes.len() || bytes[i] != b'#' {
        return i;
    }
    let mut at = skip_space(bytes, i + 1);
    if at < bytes.len() && bytes[at] == b'!' {
        at = skip_space(bytes, at + 1);
    }
    if at >= bytes.len() || bytes[at] != b'[' {
        return i;
    }
    at = skip_space(bytes, at + 1);
    if at + 3 > bytes.len() || bytes[at] != b'd' || bytes[at + 1] != b'o' || bytes[at + 2] != b'c' {
        return i;
    }
    at = skip_space(bytes, at + 3);
    if at >= bytes.len() || bytes[at] != b'=' {
        return i;
    }
    at = skip_space(bytes, at + 1);
    // A raw string: r, then n hashes, then the quote; it ends at a quote followed by n hashes.
    let mut hashes = 0;
    let mut raw = false;
    if at < bytes.len() && bytes[at] == b'r' {
        raw = true;
        at += 1;
        while at < bytes.len() && bytes[at] == b'#' {
            hashes += 1;
            at += 1;
        }
    }
    if at >= bytes.len() || bytes[at] != b'"' {
        return i;
    }
    at += 1;
    loop {
        if at >= bytes.len() {
            return i;
        }
        if !raw && bytes[at] == b'\\' {
            at += 2;
            continue;
        }
        if bytes[at] == b'"' {
            let mut seen = 0;
            while seen < hashes && at + 1 + seen < bytes.len() && bytes[at + 1 + seen] == b'#' {
                seen += 1;
            }
            if seen == hashes {
                at += 1 + hashes;
                break;
            }
        }
        at += 1;
    }
    at = skip_space(bytes, at);
    if at < bytes.len() && bytes[at] == b']' {
        at + 1
    } else {
        i
    }
}

const fn fold(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        // Only a `#` can open a doc attribute: every other byte costs nothing extra here.
        if byte == b'#' {
            let after = skip_doc(bytes, i);
            if after != i {
                i = after;
                continue;
            }
        }
        if !is_space(byte) {
            hash = (hash ^ byte as u64).wrapping_mul(PRIME);
        }
        i += 1;
    }
    hash
}

const fn separate(hash: u64) -> u64 {
    (hash ^ 0xFF).wrapping_mul(PRIME)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every fingerprint is its section file's FNV over the non-whitespace bytes; the generic section holds
    /// the mechanism's items (records, host services, need, raw types, header, call)
    /// and no kind's.
    #[test]
    fn every_fingerprint_is_its_sections_fnv() {
        assert_eq!(GENERIC_FP, fp_text(section::GENERIC.as_bytes()));
        assert_eq!(KIND_FP[2], fp_text(section::SECRET.as_bytes()));
        assert_eq!(
            KIND_ADDITIONS_FP[6],
            fp_text(section::PLANE_ADDED.as_bytes())
        );
        assert!(
            section::GENERIC.contains("BBC_GENERIC_VOCAB_ROUTE1_"),
            "the vocabularies are generic"
        );
        assert_eq!(fp_text(b" a\tb\nc\r\x0Cd "), fp_text(b"abcd"));
        assert_eq!(fp_text(b"foobar"), 0x8594_4171_f739_67e8);
        for item in [
            "BBC_GENERIC_TOKEN_SESSION",
            "BBC_GENERIC_TAG_D_ERRORS",
            "BBC_GENERIC_CRYPTO_STATUS_OK",
            "BBC_GENERIC_STRUCT_NEED_RES_REC",
            "former_names:",
            "BBC_GENERIC_STRUCT_CALL",
        ] {
            assert!(section::GENERIC.contains(item), "{item}");
        }
        for kind in [
            "STORE",
            "SECRET",
            "AUTH",
            "HOOK",
            "EXPORT",
            "PLANE",
            "TRANSPORT",
        ] {
            assert!(
                !section::GENERIC.contains(&format!("BBC_{kind}_")),
                "no {kind} item is generic"
            );
        }
        for (code, fp) in KIND_FP.iter().enumerate().skip(1) {
            assert_ne!(*fp, GENERIC_FP, "kind {code}");
        }
    }

    #[test]
    fn whitespace_never_moves_a_fingerprint() {
        assert_eq!(fp(b"pub const A: u32 = 1;"), fp(b"pub const A:u32=1;"));
        assert_ne!(fp(b"pub const A: u32 = 1;"), fp(b"pub const A: u32 = 2;"));
    }

    #[test]
    fn a_comment_never_moves_a_fingerprint() {
        let bare = fp(b"pub const A: u32 = 1; pub struct S { pub a: u32 }");
        assert_eq!(
            fp(br##"#[doc = " The first."] pub const A: u32 = 1; pub struct S { #[doc = r#" a "quoted" word"#] pub a: u32 }"##),
            bare
        );
        assert_eq!(
            fp(br#"# [doc = " an escaped \" quote ] here"] pub const A: u32 = 1; pub struct S { pub a: u32 }"#),
            bare
        );
        // rustfmt keeps the trailing comma of a vertical field list here; a comma is wire (see
        // `a_trailing_comma_is_wire`), so the comment-free text carries it too.
        assert_eq!(
            fp(stringify!(
                /// A doc comment as the compiler spells it.
                pub const A: u32 = 1;
                pub struct S {
                    /// A field's.
                    pub a: u32,
                }
            )
            .as_bytes()),
            fp(b"pub const A: u32 = 1; pub struct S { pub a: u32, }")
        );
        // Any other attribute is wire.
        assert_ne!(
            fp(b"#[repr(C)] pub struct S { pub a: u32 }"),
            fp(b"pub struct S { pub a: u32 }")
        );
    }

    /// Every comma is wire, a trailing one included, in the token hash [`fp`] (the pins that restate it hash
    /// exact token streams, FP-COMPAT).
    #[test]
    fn a_trailing_comma_is_wire() {
        assert_ne!(
            fp(b"pub struct S { pub a: u32, }"),
            fp(b"pub struct S { pub a: u32 }")
        );
        assert_ne!(fp(b"[1, 2,]"), fp(b"[1, 2]"));
        assert_ne!(fp(b"(u32,)"), fp(b"(u32)"));
    }

    /// Z3b: every layout number is text now: a record's size, alignment and each field's type and offset are
    /// in its section, so a layout change moves the text and the fingerprint (no separate word folding).
    #[test]
    fn a_layout_number_is_in_the_text() {
        assert!(
            section::SECRET.contains("size=8;align=4;role:u32@0;flags:u32@4"),
            "{}",
            section::SECRET
        );
        assert!(section::GENERIC.contains(
            "BBC_GENERIC_STRUCT_REC_HEAD \"size=8;align=4;tag:u16@0;_r:u16@2;len:u32@4\""
        ));
    }

    #[test]
    fn an_interface_change_moves_a_fingerprint() {
        let base = fp(b"pub struct S { pub a: u32, pub b: u64 } pub const N: u32 = 1;");
        for changed in [
            &b"pub struct S { pub a: u64, pub b: u64 } pub const N: u32 = 1;"[..], // a field's type
            b"pub struct S { pub b: u64, pub a: u32 } pub const N: u32 = 1;",      // field order
            b"pub struct S { pub x: u32, pub b: u64 } pub const N: u32 = 1;",      // a field's name
            b"pub struct S { pub a: u32, pub b: u64, pub c: u8 } pub const N: u32 = 1;", // a field added
            b"pub struct S { pub a: u32 } pub const N: u32 = 1;", // a field removed
            b"pub struct S { pub a: u32, pub b: u64 } pub const N: u32 = 2;", // a number
            b"#[repr(C)] pub struct S { pub a: u32, pub b: u64 } pub const N: u32 = 1;", // an attribute
        ] {
            assert_ne!(fp(changed), base);
        }
    }
}
