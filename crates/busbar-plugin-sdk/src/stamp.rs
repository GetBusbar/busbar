// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin stamp: struct, flags, `build_id_of`, `target_now` (IF §7.4), and the const builder `plugin!`
//! writes it with. Every field rule of r10 §2.3.1 step 3 that the builder can know is checked while the
//! static is evaluated, so a bad name, version, crypto word, build id or engine range is a compile error,
//! never a stamp the loader refuses at run time.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::types::{KindCode, Str};

// The stamp is the generic part's "who", identical for every kind, so it is a core contract block
// (its section in `include/busbar/generic.h` is hashed by `fp::GENERIC_FP`): a field, a flag or the format moving moves the generic fingerprint.
mechanism! {
/// The core (generic) contract's first number: 1.5.5's `TRANSPORT_VERSION` (1) plus one. A release moves a first number
/// at most once, however many changes it carries (the owner's ABI-VERSION rule; `tests/abi_1_5_5_freeze.rs`
/// checks every number here against 1.5.5's, read from `tests/fixtures/abi-1.5.5.tsv`). Re-exported by `versions`.
pub const CORE: u32 = 2;
/// The core contract's second number (see `versions` for the rule every second number follows). 1 = core 2.1:
/// the RECORD flag `need_flag::REC_SEALED` (PM ABI ruling, 2 Dec). 2 = core 2.2: the host algorithms
/// `alg::PBKDF2_HMAC_SHA512`, `alg::AES_CBC_ENCRYPT` and `alg::AES_CBC_DECRYPT` (owner, rc1 stage 2). 2.0 stays a
/// released line (`pins/core.pin`) and 2.1 a line this source still stamps, so both keep loading; the generic
/// section only gained lines (`tests/abi_1_6_0_growth.rs`).
pub const CORE_MINOR: u32 = 2;
/// An engine version as the stamp carries it (`engine_min`, `engine_max`).
#[repr(C)]
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, FromBytes, IntoBytes, Immutable, KnownLayout,
)]
pub struct EngineVersion {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    pub _reserved: u16,
}
/// The stamp's engine range is a statement a plugin author makes about a known bad engine. Its default is
/// "any": these two bounds. (Before core 2.0 the default was the engine's own minor line, which refused a
/// plugin built for 1.6 on 1.7 even when no contract had changed.)
pub const ENGINE_ANY_MIN: EngineVersion = EngineVersion {
    major: 0,
    minor: 0,
    patch: 0,
    _reserved: 0,
};
pub const ENGINE_ANY_MAX: EngineVersion = EngineVersion {
    major: u16::MAX,
    minor: u16::MAX,
    patch: u16::MAX,
    _reserved: 0,
};
#[repr(C)] // 272 bytes, align 8, little-endian (round 28: was 320)
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct Stamp {
    pub magic: [u8; 16],           //   0  b"BUSBAR\0PLUGSTAMP"
    pub format: u32,               //  16  1 (STAMP_FORMAT; scan refuses the dev formats 2 and 3)
    pub size: u32,                 //  20  272
    pub kind: u32,                 //  24  KindCode
    pub kind_abi: u32,             //  28  the kind contract's first number (versions::<KIND>)
    pub core_abi: u32,             //  32  the core contract's first number (versions::CORE)
    pub flags: u32,                //  36  STAMP_*
    pub layout: u64, //  40  the kind contract's wire fingerprint at kind_abi.kind_minor (<kind>::FP)
    pub core_layout: u64, //  48  the core contract's wire fingerprint at core_abi.core_minor (GENERIC_FP)
    pub kind_minor: u32,  //  56  the kind contract's second number
    pub core_minor: u32,  //  60  the core contract's second number
    pub kind_revision: u32, //  64  the kind interface revision the image was built against (<kind>::REVISION, row 24)
    pub _reserved2: [u8; 4], //  68  0 (the rest of format 2's duplicate "semantic" word, returned to reserve)
    pub engine_min: EngineVersion, //  72
    pub engine_max: EngineVersion, //  80
    pub name: [u8; 64], //  88  plugin identity (CARGO_PKG_NAME of the logic crate | name: arm | BUSBAR_PLUGIN_NAME)
    pub version: [u8; 32], // 152  CARGO_PKG_VERSION of the logic crate
    pub target: [u8; 32], // 184  <arch>-<os>-<env>
    pub build_id: [u8; 32], // 216  BUSBAR_BUILD_ID (64 hex) or zero with STAMP_LOCAL_BUILD
    pub crypto: [u8; 8], // 248  "host" (Rust plugins), "external" (C header), or a backend name (out_of_process only)
    pub _reserved: [u8; 16], // 256  0
}

// The typed view of busbar-ffi's `StampBytes` (what `Plugin::stamp` points at): same size and alignment.
const _: () = assert!(
    core::mem::size_of::<Stamp>() == crate::ffi::header::STAMP_SIZE
        && core::mem::size_of::<Stamp>() == core::mem::size_of::<crate::ffi::StampBytes>()
        && core::mem::align_of::<Stamp>() == core::mem::align_of::<crate::ffi::StampBytes>()
);
// Row 24: `kind_revision` sits in the first half of the old reserve word; nothing else moved.
const _: () = assert!(
    core::mem::offset_of!(Stamp, kind_revision) == 64
        && core::mem::offset_of!(Stamp, _reserved2) == 68
        && core::mem::offset_of!(Stamp, engine_min) == 72
);
pub const STAMP_MAGIC: [u8; 16] = *b"BUSBAR\0PLUGSTAMP";
pub const STAMP_LOCAL_BUILD: u32 = 1;
// Round 28: bits 2 and 4 are retired, never reused; a stamp setting
// either is StampMalformed (unknown flag). AGREED 289 stays a distribution rule (§16.183), not a stamp bit.
/// New (r4 §3.1): runs only in busbar-plugin-host, network denied (rung 3).
pub const STAMP_OUT_OF_PROCESS: u32 = 8;
pub const STAMP_FLAGS_KNOWN: u32 = 9;
/// The stamp format this source writes and its loader accepts (interface revision C.4): per contract a
/// first number, a second number and the wire fingerprint of exactly that version; no duplicate words. 1.6.0 ships it
/// as format 1 (RULE VERSIONS-ARE-155-PLUS-ONE: 1.5.5 had no stamp; the dev builds wrote 2 and 3, which are refused).
pub const STAMP_FORMAT: u32 = 1;
}

// Core 2.2 stamping follows use (MAIN, rc1 stage 2). These are not contract items (outside the `mechanism!` block, so
// no line of the generic section): they choose which core line an image names. Only a plugin built with the
// sdk feature `core-2-2`, the one way to reach `HostExt::pbkdf2_sha512_into`, `aes_cbc_encrypt_into` and
// `aes_cbc_decrypt_into`, stamps core 2.2 and needs an Engine that speaks it; every other plugin stamps core 2.1,
// exactly as before, and keeps loading on a 2.1 Engine.

/// Core 2.1's second number: the line a plugin that uses no core 2.2 item stamps.
pub const CORE_2_1_MINOR: u32 = 1;
/// Core 2.1's generic fingerprint: `include/busbar/generic.h` less core 2.2's lines (its three `ALG_*` lines, with
/// `BBC_GENERIC_CORE_MINOR` back at 1), pinned on `abi.pin`'s and `abi.frozen`'s `generic.minor 1` line
/// (`tests/abi_1_6_0_growth.rs` derives it from the section).
pub const CORE_2_1_FP: u64 = 0xf437_a64c_212d_7a55;
/// The core second number `plugin!` stamps: [`CORE_MINOR`] (2.2) with the feature `core-2-2`, else 2.1.
pub const STAMP_CORE_MINOR: u32 = if cfg!(feature = "core-2-2") {
    CORE_MINOR
} else {
    CORE_2_1_MINOR
};
/// The core fingerprint `plugin!` stamps beside [`STAMP_CORE_MINOR`]: exactly that line's.
pub const STAMP_CORE_FP: u64 = if cfg!(feature = "core-2-2") {
    crate::fp::GENERIC_FP
} else {
    CORE_2_1_FP
};
const fn build_id_of(hex: Option<&str>) -> ([u8; 32], u32) {
    // const-panics on bad hex (r10)
    let Some(hex) = hex else {
        return ([0; 32], STAMP_LOCAL_BUILD);
    };
    let digits = hex.as_bytes();
    assert!(
        digits.len() == 64,
        "BUSBAR_BUILD_ID is not 64 lowercase hex characters"
    );
    let mut id = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        id[i] = (nibble(digits[2 * i]) << 4) | nibble(digits[2 * i + 1]);
        i += 1;
    }
    (id, 0)
}
pub const fn target_now() -> [u8; 32] {
    // cfg!-derived canonical target
    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else if cfg!(target_arch = "arm") {
        "arm"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else if cfg!(target_arch = "powerpc64") {
        "powerpc64"
    } else if cfg!(target_arch = "s390x") {
        "s390x"
    } else if cfg!(target_arch = "loongarch64") {
        "loongarch64"
    } else {
        panic!("target_now: an architecture with no canonical stamp spelling")
    };
    let os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "freebsd") {
        "freebsd"
    } else if cfg!(target_os = "netbsd") {
        "netbsd"
    } else if cfg!(target_os = "openbsd") {
        "openbsd"
    } else if cfg!(target_os = "illumos") {
        "illumos"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else {
        panic!("target_now: an operating system with no canonical stamp spelling")
    };
    let env = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else if cfg!(target_env = "") {
        "none"
    } else {
        panic!("target_now: a target environment with no canonical stamp spelling")
    };
    let mut target = [0u8; 32];
    let at = put(&mut target, 0, arch.as_bytes());
    let at = put(&mut target, at, b"-");
    let at = put(&mut target, at, os.as_bytes());
    let at = put(&mut target, at, b"-");
    put(&mut target, at, env.as_bytes());
    target
}
// `scan` (find exactly one stamp in image bytes and validate every field, r10 step 3) lives in the loader's
// `scan.rs` (L1), its only callers being admit and pack: `pub fn stamp(image: &[u8]) -> Result<Stamp, StampScanErr>`.

/// What `plugin!` states for one image; `emit` turns it into the 272 stamp bytes.
#[doc(hidden)]
pub struct Spec<'a> {
    pub kind: KindCode,
    pub kind_abi: u32,
    /// `<kind>::MINOR`: the kind contract's second number this image was built against.
    pub kind_minor: u32,
    /// `<kind>::FP`: the stamp's `layout` field.
    pub layout: u64,
    pub out_of_process: bool,
    /// The `engine_min:`/`engine_max:` arms: an optional statement about a known bad engine. None = any.
    pub engine_min: Option<&'a str>,
    pub engine_max: Option<&'a str>,
    pub name: &'a str,
    pub version: &'a str,
    /// `BUSBAR_BUILD_ID` as the build saw it.
    pub build_id: Option<&'a str>,
    /// `"host"`, or the out-of-process host's backend name.
    pub crypto: &'a str,
}

/// The stamp `spec` states, every field checked (a const panic is a compile error in `plugin!`'s static).
///
/// `#[inline]` keeps the stamp's magic in exactly one place in an image: the stamp itself. `plugin!` only
/// evaluates `emit` at compile time, but a plain `pub fn` is also code-generated in this crate, with
/// `STAMP_MAGIC` as a 16-byte constant of its own. A linker that keeps whole merged constant sections (GNU ld,
/// the aarch64-linux default) then leaves that second magic in every image, and admission's scan refuses the
/// image as carrying two stamps. An `#[inline]` function is generated only in a crate that calls it at run time,
/// and no image does.
#[doc(hidden)]
#[inline]
pub const fn emit(spec: &Spec<'_>) -> crate::ffi::StampBytes {
    assert!(
        valid_name(spec.name),
        "the plugin name is not [a-z0-9-], 1 to 64 bytes, with no leading or trailing '-'"
    );
    assert!(
        valid_version(spec.version),
        "the plugin version is not a SemVer `x.y.z[-pre][+build]` of at most 32 bytes"
    );
    assert!(
        valid_crypto(spec.crypto),
        "the stamp's crypto name is not 1 to 8 bytes of [a-z0-9-], or is the reserved `external`"
    );
    assert!(
        spec.out_of_process || is(spec.crypto, "host"),
        "only an out_of_process plugin names a crypto backend"
    );
    let engine_min = engine(spec.engine_min, ENGINE_ANY_MIN);
    let engine_max = engine(spec.engine_max, ENGINE_ANY_MAX);
    assert!(
        !engine_above(engine_min, engine_max),
        "engine_min is above engine_max"
    );
    let (build_id, local) = build_id_of(spec.build_id);
    let flags = local
        | if spec.out_of_process {
            STAMP_OUT_OF_PROCESS
        } else {
            0
        };
    // Stamping follows use: core 2.2 only with the feature that opens its host algorithms.
    let core = STAMP_CORE_FP;
    let mut b = [0u8; 272];
    put(&mut b, 0, &STAMP_MAGIC);
    put(&mut b, 16, &STAMP_FORMAT.to_le_bytes());
    put(&mut b, 20, &272u32.to_le_bytes());
    put(&mut b, 24, &(spec.kind as u32).to_le_bytes());
    put(&mut b, 28, &spec.kind_abi.to_le_bytes());
    put(&mut b, 32, &CORE.to_le_bytes());
    put(&mut b, 36, &flags.to_le_bytes());
    put(&mut b, 40, &spec.layout.to_le_bytes());
    put(&mut b, 48, &core.to_le_bytes());
    put(&mut b, 56, &spec.kind_minor.to_le_bytes());
    put(&mut b, 60, &STAMP_CORE_MINOR.to_le_bytes());
    // The SDK writes the revision this crate speaks for the kind: the image states what it was built against.
    put(
        &mut b,
        64,
        &crate::versions::revision_of(spec.kind).to_le_bytes(),
    );
    put_engine(&mut b, 72, engine_min);
    put_engine(&mut b, 80, engine_max);
    put(&mut b, 88, spec.name.as_bytes());
    put(&mut b, 152, spec.version.as_bytes());
    put(&mut b, 184, &target_now());
    put(&mut b, 216, &build_id);
    put(&mut b, 248, spec.crypto.as_bytes());
    crate::ffi::StampBytes(b)
}

/// The stamp name by precedence (r10 §2.3.2): the `name:` arm, else `BUSBAR_PLUGIN_NAME`, else the logic
/// crate's `CARGO_PKG_NAME`.
#[doc(hidden)]
pub const fn pick_name<'a>(
    arm: Option<&'a str>,
    env: Option<&'a str>,
    package: &'a str,
) -> &'a str {
    match (arm, env) {
        (Some(name), _) | (None, Some(name)) => name,
        (None, None) => package,
    }
}

/// The stamp version (RC1-VERSION-STRINGS): the logic crate's `CARGO_PKG_VERSION`, or the release version it was
/// built for (`BUSBAR_RELEASE_VERSION`, the tag's version, which must be that crate version or a pre-release of it):
/// a plugin built from v1.6.0-rc.1 states 1.6.0-rc.1, and its pack's manifest (read from the stamp) says the same.
#[doc(hidden)]
pub const fn pick_version<'a>(package: &'a str, stamp: Option<&'a str>) -> &'a str {
    crate::versions::release(package, stamp)
}

/// The header's `former_names` (round 11): comma-separated stamp names, each `valid_name`; none = empty.
#[doc(hidden)]
pub const fn former_names(names: Option<&'static str>) -> Str<'static> {
    let Some(names) = names else {
        return Str::EMPTY;
    };
    let b = names.as_bytes();
    let (mut start, mut i) = (0, 0);
    while i <= b.len() {
        if i == b.len() || b[i] == b',' {
            assert!(
                valid_name_bytes(b, start, i),
                "a former name is not [a-z0-9-], 1 to 64 bytes, with no leading or trailing '-'"
            );
            start = i + 1;
        }
        i += 1;
    }
    Str::new(names)
}

/// r10 `valid_name`: `[a-z0-9-]`, 1..=64 bytes, no leading or trailing `-`.
const fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    valid_name_bytes(b, 0, b.len())
}

const fn valid_name_bytes(b: &[u8], start: usize, end: usize) -> bool {
    if end <= start || end - start > 64 || b[start] == b'-' || b[end - 1] == b'-' {
        return false;
    }
    let mut i = start;
    while i < end {
        if !matches!(b[i], b'a'..=b'z' | b'0'..=b'9' | b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// r10 `valid_semver` plus the step-3 charset: `x.y.z` decimal, then nothing or a `-`/`+` suffix, every
/// byte in `[0-9A-Za-z.+-]`, at most 32 bytes.
const fn valid_version(version: &str) -> bool {
    let b = version.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'.' | b'+' | b'-') {
            return false;
        }
        i += 1;
    }
    let mut at = 0;
    let mut part = 0;
    while part < 3 {
        let start = at;
        while at < b.len() && b[at].is_ascii_digit() {
            at += 1;
        }
        if at == start {
            return false;
        }
        if part < 2 {
            if at >= b.len() || b[at] != b'.' {
                return false;
            }
            at += 1;
        }
        part += 1;
    }
    at == b.len() || b[at] == b'-' || b[at] == b'+'
}

/// The `crypto` field: 1..=8 bytes of `[a-z0-9-]`, never the C header's reserved `external`.
const fn valid_crypto(crypto: &str) -> bool {
    let b = crypto.as_bytes();
    if b.is_empty() || b.len() > 8 || is(crypto, "external") {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !matches!(b[i], b'a'..=b'z' | b'0'..=b'9' | b'-') {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether `a` is a later engine version than `b`.
const fn engine_above(a: EngineVersion, b: EngineVersion) -> bool {
    if a.major != b.major {
        return a.major > b.major;
    }
    if a.minor != b.minor {
        return a.minor > b.minor;
    }
    a.patch > b.patch
}

/// An engine bound: `text` (`x.y.z`), or `any` when the plugin states none.
const fn engine(text: Option<&str>, any: EngineVersion) -> EngineVersion {
    let Some(text) = text else {
        return any;
    };
    let b = text.as_bytes();
    let mut parts = [0u16; 3];
    let (mut part, mut at) = (0, 0);
    while part < 3 {
        let start = at;
        let mut value: u32 = 0;
        while at < b.len() && b[at].is_ascii_digit() {
            value = value * 10 + (b[at] - b'0') as u32;
            assert!(
                value <= u16::MAX as u32,
                "an engine bound part is over 65535"
            );
            at += 1;
        }
        assert!(at > start, "an engine bound is not `x.y.z`");
        parts[part] = value as u16;
        part += 1;
        if part < 3 {
            assert!(
                at < b.len() && b[at] == b'.',
                "an engine bound is not `x.y.z`"
            );
            at += 1;
        }
    }
    assert!(at == b.len(), "an engine bound is not `x.y.z`");
    EngineVersion {
        major: parts[0],
        minor: parts[1],
        patch: parts[2],
        _reserved: 0,
    }
}

const fn nibble(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => panic!("BUSBAR_BUILD_ID is not 64 lowercase hex characters"),
    }
}

const fn is(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Copy `src` into `dst` at `at`; returns the end.
const fn put(dst: &mut [u8], at: usize, src: &[u8]) -> usize {
    let mut i = 0;
    while i < src.len() {
        dst[at + i] = src[i];
        i += 1;
    }
    at + src.len()
}

const fn put_engine(dst: &mut [u8], at: usize, v: EngineVersion) {
    put(dst, at, &v.major.to_le_bytes());
    put(dst, at + 2, &v.minor.to_le_bytes());
    put(dst, at + 4, &v.patch.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stamping follows use (MAIN, rc1 stage 2): an image stamps core 2.2 (the source's own line, GENERIC_FP) only
    /// when built with the feature `core-2-2`, the one way to reach the core 2.2 host algorithms; every other image
    /// stamps core 2.1 at the 2.1 fingerprint, so it loads on a core 2.1 Engine. `sdk-standalone` runs this both
    /// ways (`--no-default-features` and `--all-features`).
    #[test]
    fn an_image_stamps_core_2_2_only_when_it_can_call_a_core_2_2_algorithm() {
        // Core 2.1: second number 1 at its generic fingerprint (`CORE_2_1_MINOR`, `CORE_2_1_FP`).
        const AT_2_1: (u32, u64) = (1, 0xf437_a64c_212d_7a55);
        assert_eq!((CORE, CORE_MINOR), (2, 2), "the source speaks core 2.2");
        assert_ne!(AT_2_1.1, crate::fp::GENERIC_FP);
        let want = if cfg!(feature = "core-2-2") {
            (CORE_MINOR, crate::fp::GENERIC_FP)
        } else {
            AT_2_1
        };
        let bytes = emit(&spec("busbar-secret-env", false, "host")).0;
        let minor = u32::from_le_bytes(bytes[60..64].try_into().expect("4"));
        let wire = u64::from_le_bytes(bytes[48..56].try_into().expect("8"));
        assert_eq!((minor, wire), want, "the emitted stamp names that line");
    }

    fn spec<'a>(name: &'a str, out_of_process: bool, crypto: &'a str) -> Spec<'a> {
        Spec {
            kind: KindCode::Secret,
            kind_abi: 3,
            kind_minor: 0,
            layout: 0x0123_4567_89ab_cdef,
            out_of_process,
            engine_min: Some("1.6.2"),
            engine_max: None,
            name,
            version: "1.6.0-rc.1+abc",
            build_id: None,
            crypto,
        }
    }

    /// IF §7.4: every field at its frozen offset, little-endian, and the typed view reads them back.
    #[test]
    fn the_stamp_is_272_bytes_with_every_field_at_its_offset() {
        let bytes = emit(&spec("busbar-secret-env", false, "host")).0;
        assert_eq!(bytes.len(), 272);
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4"));
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8"));
        assert_eq!(&bytes[..16], b"BUSBAR\0PLUGSTAMP");
        assert_eq!(
            u32_at(16),
            1,
            "format 1 (interface revision C.4, numbered 1 for 1.6.0)"
        );
        assert_eq!(u32_at(20), 272);
        assert_eq!(u32_at(24), KindCode::Secret as u32);
        assert_eq!(u32_at(28), 3, "the kind's first number: secret 3");
        assert_eq!(u32_at(32), CORE);
        assert_eq!(
            u32_at(36),
            STAMP_LOCAL_BUILD,
            "no BUSBAR_BUILD_ID: LOCAL_BUILD"
        );
        assert_eq!(u64_at(40), 0x0123_4567_89ab_cdef);
        assert_eq!(
            u64_at(48),
            STAMP_CORE_FP,
            "the core line `plugin!` stamps (stamping follows use)"
        );
        assert_eq!(u32_at(56), 0, "the kind's second number");
        assert_eq!(u32_at(60), STAMP_CORE_MINOR, "the core's second number");
        assert_eq!(
            u32_at(64),
            crate::versions::revision_of(KindCode::Secret),
            "row 24: the kind interface revision the image was built against"
        );
        assert_eq!(
            u32_at(68),
            0,
            "the rest of the old word, returned to reserve"
        );
        assert_eq!(&bytes[88..88 + 17], b"busbar-secret-env");
        assert!(bytes[88 + 17..152].iter().all(|&b| b == 0), "NUL-padded");
        assert_eq!(&bytes[152..152 + 14], b"1.6.0-rc.1+abc");
        assert_eq!(&bytes[184..216], &target_now());
        assert!(bytes[216..248].iter().all(|&b| b == 0), "zero build id");
        assert_eq!(&bytes[248..252], b"host");
        assert!(bytes[256..].iter().all(|&b| b == 0), "reserved");

        let stamp = Stamp::read_from_bytes(&bytes[..]).expect("272 bytes");
        assert_eq!(stamp.magic, STAMP_MAGIC);
        assert_eq!(stamp.kind, KindCode::Secret as u32);
        assert_eq!(
            (
                stamp.engine_min.major,
                stamp.engine_min.minor,
                stamp.engine_min.patch
            ),
            (1, 6, 2)
        );
        assert_eq!(stamp.engine_max, ENGINE_ANY_MAX, "any engine by default");
        assert_eq!((stamp.kind_abi, stamp.kind_minor), (3, 0));
        assert_eq!((stamp.core_abi, stamp.core_minor), (CORE, STAMP_CORE_MINOR));
        assert_eq!(
            stamp.kind_revision,
            crate::versions::revision_of(KindCode::Secret)
        );
        assert_eq!(stamp._reserved2, [0; 4]);
        assert_eq!(stamp.flags & !STAMP_FLAGS_KNOWN, 0);
    }

    /// Round 28: only bits 1 and 8 exist; out_of_process sets 8 and names its backend.
    #[test]
    fn out_of_process_sets_its_flag_and_crypto_name() {
        let stamp = Stamp::read_from_bytes(&emit(&spec("rtc", true, "ring")).0[..]).expect("stamp");
        assert_eq!(stamp.flags, STAMP_LOCAL_BUILD | STAMP_OUT_OF_PROCESS);
        assert_eq!(&stamp.crypto[..5], b"ring\0");
        assert_eq!(STAMP_FLAGS_KNOWN, STAMP_LOCAL_BUILD | STAMP_OUT_OF_PROCESS);
    }

    #[test]
    fn a_build_id_is_64_lowercase_hex() {
        let hex = "00ff".repeat(16);
        let (id, flags) = build_id_of(Some(&hex));
        assert_eq!(flags, 0, "a build id clears LOCAL_BUILD");
        assert_eq!(id[..2], [0x00, 0xff]);
        assert_eq!(build_id_of(None), ([0; 32], STAMP_LOCAL_BUILD));
        assert!(std::panic::catch_unwind(|| build_id_of(Some("00FF"))).is_err());
        assert!(std::panic::catch_unwind(|| build_id_of(Some(&"0F".repeat(32)))).is_err());
    }

    #[test]
    fn the_target_is_arch_os_env() {
        let target = target_now();
        let text =
            core::str::from_utf8(&target[..target.iter().position(|&b| b == 0).unwrap_or(32)])
                .expect("ascii");
        assert_eq!(text.split('-').count(), 3, "{text}");
        assert!(
            text.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
        );
        assert!(text.starts_with(std::env::consts::ARCH), "{text}");
    }

    /// RC1-VERSION-STRINGS: a plugin built from v1.6.0-rc.1 (crate 1.6.0, `BUSBAR_RELEASE_VERSION` 1.6.0-rc.1)
    /// states 1.6.0-rc.1 to core, and its pack's manifest (read from this stamp) says the same; unstamped, 1.6.0.
    #[test]
    fn a_plugin_built_from_the_rc_tag_states_the_rc() {
        assert_eq!(pick_version("1.6.0", Some("1.6.0-rc.1")), "1.6.0-rc.1");
        assert_eq!(pick_version("1.6.0", None), "1.6.0");
        assert_eq!(pick_version("2.0.0", Some("2.0.0")), "2.0.0");
        let mut s = spec("busbar-secret-env", false, "host");
        s.version = pick_version("1.6.0", Some("1.6.0-rc.1"));
        let bytes = emit(&s);
        let stamp = Stamp::read_from_bytes(&bytes.0[..]).expect("a stamp");
        assert_eq!(&stamp.version[..10], b"1.6.0-rc.1");
        assert!(stamp.version[10..].iter().all(|&b| b == 0));
    }

    #[test]
    #[should_panic(expected = "BUSBAR_RELEASE_VERSION")]
    fn a_plugin_stamped_with_another_release_is_refused() {
        let _ = pick_version("1.6.0", Some("1.7.0"));
    }

    #[test]
    fn names_versions_and_crypto_words_follow_r10() {
        assert!(valid_name("busbar-store-example"));
        assert!(!valid_name("-lead") && !valid_name("trail-") && !valid_name("Upper"));
        assert!(!valid_name("") && !valid_name(&"a".repeat(65)));
        assert!(
            valid_version("1.6.0") && valid_version("1.6.0-rc.1") && valid_version("10.0.3+b.7")
        );
        assert!(
            !valid_version("1.6") && !valid_version("1.6.0 ") && !valid_version("1.6.0-\x1b[2J")
        );
        assert!(valid_crypto("host") && valid_crypto("aws-lc"));
        assert!(!valid_crypto("external") && !valid_crypto("") && !valid_crypto("nine-char"));
        assert_eq!(pick_name(Some("arm"), Some("env"), "pkg"), "arm");
        assert_eq!(pick_name(None, Some("env"), "pkg"), "env");
        assert_eq!(pick_name(None, None, "pkg"), "pkg");
        assert_eq!(former_names(None).get(), "");
        assert_eq!(
            former_names(Some("example,busbar-store-example-plugin")).get(),
            "example,busbar-store-example-plugin"
        );
        assert!(std::panic::catch_unwind(|| former_names(Some("ok,,bad"))).is_err());
    }

    #[test]
    fn an_engine_bound_is_any_unless_stated() {
        assert_eq!(engine(None, ENGINE_ANY_MIN), ENGINE_ANY_MIN);
        assert_eq!(engine(None, ENGINE_ANY_MAX), ENGINE_ANY_MAX);
        assert_eq!(engine(Some("1.7.7"), ENGINE_ANY_MIN).patch, 7);
        assert_eq!(
            engine(Some("2.0.0"), ENGINE_ANY_MIN).major,
            2,
            "any line may be named"
        );
        assert!(std::panic::catch_unwind(|| engine(Some("1.6"), ENGINE_ANY_MIN)).is_err());
    }
}
