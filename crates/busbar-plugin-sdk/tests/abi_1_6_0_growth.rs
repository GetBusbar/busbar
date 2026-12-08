// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.6.0 interface growth, additive only (the PM's ABI ruling, 2 Dec). Nothing frozen moves: every first
//! number and BASE fingerprint of `abi.frozen`, the BASE sections they hash and the released line
//! `pins/core.pin` `2.0` (core 2.0's fingerprint) stay byte for byte. What grows goes through the two additive axes:
//! - **core 2.1**, the core's second number (`CORE_MINOR`): the RECORD flag `REC_SEALED` (H-MCP-AUTHZ N1). The
//!   generic section only gains its line and moves `BBC_GENERIC_CORE_MINOR` to 1; with those two lines taken
//!   back it is the 2.0 section byte for byte, so a 2.0 image (released line `2.0`) keeps loading and a 2.1 one
//!   stamps the 2.1 fingerprint, pinned on the `generic.minor` revision line. `REC_OP_MASK` (a mask helper with
//!   no wire meaning) is not a contract item;
//! - **plane revision 4**: the facts `F_MEMBER_REFUSAL` and `F_ASK_PENDING` and the channel `CH_WATCH`.
//!   Revisions 2 and 3 keep their items;
//! - **auth revision 2**: the login records `L_CHALLENGE` and `L_PRIOR_GRANT` and the style `STYLE_CHALLENGE`.
//! - **hook revision 2** (packaged guardrails E2, owner ruling 1 Dec): the send stage `STAGE_SEND`, the send/output
//!   facts and the view record `PRIOR_TAIL`.
//!
//! Each `.added` revision line of `abi.pin` (and `abi.frozen`) carries the additions hash the code computes.

use busbar_plugin_sdk as abi;

use abi::fp::{GENERIC_FP, fp_text};
use abi::types::KindCode;
use abi::versions;

fn read(name: &str) -> String {
    let path = format!("{}/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{name} is readable: {error}"))
}

/// The frozen part of `abi.frozen` (and `abi.pin`): each contract's first number and BASE fingerprint as the
/// interface move left them. Never edited by an additive change.
const FROZEN: [&str; 8] = [
    "generic 2 0xb80fd7004d6ec6ba",
    "store 3 0x30d421e9e4756a50",
    "secret 2 0x0134a70f6eafb221",
    "auth 3 0x871494ba5aa6da6f",
    "hook 2 0x8bdae8280d43a846",
    "export 3 0xf54eee83c93199ff",
    "plane 1 0x9901ca484715c01f",
    "transport 1 0x4d311699dfb91ee3",
];

/// The released core line (`pins/core.pin`, held equal to the frozen `generic` line by plugin-loader's released
/// tests; this crate is also tested alone, without the engine tree): core 2.0 at the frozen generic fingerprint.
const CORE_2_0: &str = "2.0 0xb80fd7004d6ec6ba";

/// Core 2.1's generic fingerprint (`stamp::CORE_2_1_FP`), restated: the `generic.minor 1` revision line.
const CORE_2_1_FP: u64 = 0xf437_a64c_212d_7a55;

/// `abi.frozen`'s fingerprint (`fp::fp_text`, whitespace skipped) as the owner froze it: core 2.2 leaves it byte-identical.
const ABI_FROZEN_FP: u64 = 0xd3b9_c534_57c9_b530;

/// The lines core 2.1 adds to the generic section, and its second-number line at 2.0 and at 2.1.
const CORE_2_1_ADDED: [&str; 1] = ["#define BBC_GENERIC_NEED_FLAG_REC_SEALED ((uint32_t)0x8u)"];
const CORE_MINOR_AT_2_0: &str = "#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x0u)";
const CORE_MINOR_AT_2_1: &str = "#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x1u)";

/// The fingerprint a hex word states (`0x<16 hex>`).
fn hex(word: &str) -> u64 {
    let digits = word
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("`{word}` is 0x<hex>"));
    u64::from_str_radix(digits, 16).unwrap_or_else(|error| panic!("`{word}`: {error}"))
}

/// Core 2.1 is REC_SEALED over the released 2.0 line: the 2.1 section (the generic section less core 2.2's lines)
/// carries the flag and the moved second number and nothing else new (with both taken back it hashes to the
/// released 2.0 fingerprint); REC_OP_MASK is no contract item; the 2.1 fingerprint is a line of its own.
#[test]
fn core_2_1_adds_rec_sealed_over_the_released_2_0_line() {
    let generic = at_2_1();
    let lines: Vec<&str> = generic.lines().collect();
    assert_eq!(
        fp_text(generic.as_bytes()),
        CORE_2_1_FP,
        "the generic section less core 2.2's lines is the 2.1 section: CORE_2_1_FP"
    );
    assert!(
        lines.contains(&CORE_MINOR_AT_2_1),
        "generic.h states `{CORE_MINOR_AT_2_1}`"
    );
    for added in CORE_2_1_ADDED {
        assert!(lines.contains(&added), "generic.h states `{added}`");
    }
    assert!(
        !generic.contains("REC_OP_MASK"),
        "REC_OP_MASK is a mask helper with no wire meaning: no contract item"
    );
    let at_2_0: Vec<&str> = lines
        .iter()
        .filter(|line| !CORE_2_1_ADDED.contains(*line))
        .map(|line| {
            if *line == CORE_MINOR_AT_2_1 {
                CORE_MINOR_AT_2_0
            } else {
                *line
            }
        })
        .collect();
    let (_, wire) = CORE_2_0.split_once(' ').expect("`2.0 0x<hex>`");
    assert_eq!(
        format!("generic 2 {wire}"),
        FROZEN[0],
        "the frozen generic line is the released 2.0 line"
    );
    assert_eq!(
        fp_text(at_2_0.join("\n").as_bytes()),
        hex(wire),
        "generic.h less core 2.1's lines is the released 2.0 section byte for byte: only additions"
    );
    assert_ne!(
        CORE_2_1_FP,
        hex(wire),
        "core 2.1 has its own fingerprint, never the released 2.0 one"
    );
}

/// The lines core 2.2 adds to the generic section (owner, rc1 stage 2: the host algorithms an Oracle O5LOGON login
/// needs), and its second-number line.
const CORE_2_2_ADDED: [&str; 3] = [
    "#define BBC_GENERIC_ALG_AES_CBC_DECRYPT ((uint32_t)0x65u)",
    "#define BBC_GENERIC_ALG_AES_CBC_ENCRYPT ((uint32_t)0x64u)",
    "#define BBC_GENERIC_ALG_PBKDF2_HMAC_SHA512 ((uint32_t)0x21u)",
];
const CORE_MINOR_AT_2_2: &str = "#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x2u)";

/// The generic section with core 2.2's lines taken back: the 2.1 section.
fn at_2_1() -> String {
    read("include/busbar/generic.h")
        .lines()
        .filter(|line| !CORE_2_2_ADDED.contains(line))
        .map(|line| {
            if line == CORE_MINOR_AT_2_2 {
                CORE_MINOR_AT_2_1
            } else {
                line
            }
        })
        .collect::<Vec<&str>>()
        .join("\n")
}

/// Core 2.2 is three host algorithms over the 2.1 line (PBKDF2_HMAC_SHA512 = 33, AES_CBC_ENCRYPT = 100,
/// AES_CBC_DECRYPT = 101): the source speaks second number 2; the generic section carries their three lines and the
/// moved second number and nothing else new (with those taken back it is the 2.1 section, CORE_2_1_FP); no struct,
/// entry or kind moves, so every kind fingerprint stays.
#[test]
fn core_2_2_adds_the_host_cbc_and_pbkdf2_sha512_algorithms_over_core_2_1() {
    assert_eq!(versions::CORE_MINOR, 2, "core speaks 2.2");
    assert_eq!(versions::CORE_CONTRACT.speaks.second, 2);
    let generic = read("include/busbar/generic.h");
    let lines: Vec<&str> = generic.lines().collect();
    assert!(lines.contains(&CORE_MINOR_AT_2_2));
    for added in CORE_2_2_ADDED {
        assert!(lines.contains(&added), "generic.h states `{added}`");
    }
    assert_eq!(fp_text(at_2_1().as_bytes()), CORE_2_1_FP);
    assert_ne!(GENERIC_FP, CORE_2_1_FP, "core 2.2 has its own fingerprint");
    assert_eq!(
        GENERIC_FP, 0xc6e4_ff8c_d1b3_2340,
        "the core 2.2 fingerprint"
    );
}

/// Core 2.2's numbers are the proposal's, the stamp's 2.1 line is the pinned one, and the core contract still
/// stamps 2.1, so a dev Engine admits the images that use no core 2.2 algorithm.
#[test]
fn core_2_2_numbers_and_the_2_1_line_still_stamped() {
    assert_eq!(
        (
            abi::host::alg::PBKDF2_HMAC_SHA512,
            abi::host::alg::AES_CBC_ENCRYPT,
            abi::host::alg::AES_CBC_DECRYPT
        ),
        (33, 100, 101)
    );
    assert_eq!(
        (abi::stamp::CORE_2_1_MINOR, abi::stamp::CORE_2_1_FP),
        (1, CORE_2_1_FP)
    );
    assert_eq!(
        versions::CORE_CONTRACT.stamped,
        &[versions::Line {
            version: versions::Version {
                first: 2,
                second: 1
            },
            wire: CORE_2_1_FP,
        }],
        "the core 2.1 line is still stamped, so a dev Engine admits it"
    );
}

/// The frozen part of the pin is untouched, core 2.1 stays its revision line `generic.minor 1` in both files, and
/// core 2.2 is a revision line of abi.pin alone (`generic.minor 2` with GENERIC_FP): abi.frozen stays byte-identical.
#[test]
fn the_frozen_lines_stay_and_core_2_1_is_a_revision_line() {
    let minor = format!("generic.minor 1 0x{CORE_2_1_FP:016x}");
    let minor_2_2 = format!("generic.minor 2 0x{GENERIC_FP:016x}");
    for name in ["abi.frozen", "abi.pin"] {
        let text = read(name);
        let lines: Vec<&str> = text.lines().collect();
        for frozen in FROZEN {
            assert!(lines.contains(&frozen), "{name} keeps `{frozen}`");
        }
        assert!(
            lines.contains(&minor.as_str()),
            "{name} pins core 2.1 as `{minor}`"
        );
        assert_eq!(
            lines.contains(&minor_2_2.as_str()),
            name == "abi.pin",
            "core 2.2 is pinned in abi.pin only, as `{minor_2_2}`"
        );
    }
    assert_eq!(
        fp_text(read("abi.frozen").as_bytes()),
        ABI_FROZEN_FP,
        "abi.frozen is byte-identical to the frozen file (whitespace aside)"
    );
    let generic = read("include/busbar/generic.h");
    assert_eq!(fp_text(generic.as_bytes()), GENERIC_FP);
}

#[test]
fn the_rc1_plane_additions_share_one_revision_after_the_pre_growth_freeze() {
    // The SDK freeze at a3f879a4 predates the rc1 additions. The v1.5.5
    // linker contract had no plane kind.
    const PRE_GROWTH_PLANE_REVISION: u32 = 3;
    let release_revision = PRE_GROWTH_PLANE_REVISION + 1;
    assert_eq!(versions::revision_of(KindCode::Plane), release_revision);
    assert_eq!(abi::plane::F_MEMBER_REFUSAL_SINCE, release_revision);
    assert_eq!(abi::plane::CH_WATCH_SINCE, release_revision);
    assert_eq!(abi::plane::F_ASK_PENDING_SINCE, release_revision);
}

/// The revision 4 additions preserve the revision 2 and 3 items and the plane BASE fingerprint.
#[test]
fn plane_revision_4_adds_f_ask_pending_and_keeps_revisions_2_and_3() {
    assert_eq!(versions::revision_of(KindCode::Plane), 4);
    let added = read("include/busbar/plane.added.h");
    let lines: Vec<&str> = added.lines().collect();
    for want in [
        "#define BBC_PLANE_F_ASK_PENDING ((uint32_t)0x20Fu)",
        "#define BBC_PLANE_F_ASK_PENDING_SINCE \"4\"",
        "#define BBC_PLANE_F_MEMBER_REFUSAL ((uint32_t)0x20Eu)",
        "#define BBC_PLANE_F_MEMBER_REFUSAL_SINCE \"4\"",
        "#define BBC_PLANE_TAG_UP_ORIGIN_PATH ((uint16_t)0x0205u)",
        "#define BBC_PLANE_TAG_UP_ORIGIN_PATH_SINCE \"2;not_stated\"",
        "#define BBC_PLANE_W_PROVIDER ((uint32_t)0x10Au)",
        "#define BBC_PLANE_W_PROVIDER_SINCE \"3\"",
    ] {
        assert!(lines.contains(&want), "plane.added.h states `{want}`");
    }
    assert_eq!(fp_text(added.as_bytes()), abi::plane::ADDITIONS_FP);
    assert_eq!(
        fp_text(read("include/busbar/plane.h").as_bytes()),
        0x9901_ca48_4715_c01f,
        "the plane BASE section is untouched"
    );
    let line = format!(
        "plane.added revision=4 floor=1 minor=0 0x{:016x}",
        abi::plane::ADDITIONS_FP
    );
    for name in ["abi.frozen", "abi.pin"] {
        assert!(
            read(name).lines().any(|have| have == line),
            "{name} pins `{line}`"
        );
    }
}

/// Auth revision 2 adds the login records L_CHALLENGE and L_PRIOR_GRANT and the style STYLE_CHALLENGE (all
/// since 2); the auth BASE section is untouched; the r2 line pins the computed additions hash.
#[test]
fn auth_revision_2_adds_the_challenge_records_and_style() {
    assert_eq!(versions::revision_of(KindCode::Auth), 2);
    let added = read("include/busbar/auth.added.h");
    let lines: Vec<&str> = added.lines().collect();
    for want in [
        "#define BBC_AUTH_STYLE_CHALLENGE ((uint64_t)0x10ull)",
        "#define BBC_AUTH_STYLE_CHALLENGE_SINCE \"2\"",
        "#define BBC_AUTH_TAG_L_CHALLENGE ((uint16_t)0x012Cu)",
        "#define BBC_AUTH_TAG_L_CHALLENGE_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_L_PRIOR_GRANT ((uint16_t)0x012Du)",
        "#define BBC_AUTH_TAG_L_PRIOR_GRANT_SINCE \"2;not_stated\"",
    ] {
        assert!(lines.contains(&want), "auth.added.h states `{want}`");
    }
    assert_eq!(fp_text(added.as_bytes()), abi::auth::ADDITIONS_FP);
    assert_eq!(
        fp_text(read("include/busbar/auth.h").as_bytes()),
        0x8714_94ba_5aa6_da6f,
        "the auth BASE section is untouched"
    );
    let line = format!(
        "auth.added revision=2 floor=1 minor=0 0x{:016x}",
        abi::auth::ADDITIONS_FP
    );
    for name in ["abi.frozen", "abi.pin"] {
        assert!(
            read(name).lines().any(|have| have == line),
            "{name} pins `{line}`"
        );
    }
}

/// Hook revision 2 (packaged guardrails, DESIGN v12 E2, owner ruling 1 Dec: in the rev-4 lock): the send stage
/// STAGE_SEND, the send/output facts S_WIRE_FORMAT, S_RESEND, S_DEADLINE_MS, S_FINAL, S_GRANT (GRANT_RO /
/// GRANT_RW), S_RELEASE_LEN, S_PATH, S_METHOD, S_MESSAGE_KIND (MESSAGE_TEXT / MESSAGE_BINARY) and S_HEAD_PATH,
/// and the view record PRIOR_TAIL, all since 2. The retired keys 0x115 and 0x119 are not reused and no plane
/// fact is added. The hook BASE section is untouched; the r2 line pins the computed additions hash.
#[test]
fn hook_revision_2_adds_the_send_and_output_items() {
    assert_eq!(versions::revision_of(KindCode::Hook), 2);
    let added = read("include/busbar/hook.added.h");
    let lines: Vec<&str> = added.lines().collect();
    for want in [
        "#define BBC_HOOK_STAGE_SEND ((uint64_t)0x5ull)",
        "#define BBC_HOOK_STAGE_SEND_SINCE \"2\"",
        "#define BBC_HOOK_S_WIRE_FORMAT ((uint32_t)0x11Au)",
        "#define BBC_HOOK_S_RESEND ((uint32_t)0x11Bu)",
        "#define BBC_HOOK_S_DEADLINE_MS ((uint32_t)0x11Cu)",
        "#define BBC_HOOK_S_FINAL ((uint32_t)0x11Du)",
        "#define BBC_HOOK_S_GRANT ((uint32_t)0x11Eu)",
        "#define BBC_HOOK_S_RELEASE_LEN ((uint32_t)0x11Fu)",
        "#define BBC_HOOK_S_PATH ((uint32_t)0x120u)",
        "#define BBC_HOOK_S_METHOD ((uint32_t)0x121u)",
        "#define BBC_HOOK_S_MESSAGE_KIND ((uint32_t)0x122u)",
        "#define BBC_HOOK_S_HEAD_PATH ((uint32_t)0x123u)",
        "#define BBC_HOOK_GRANT_RO ((uint64_t)0x1ull)",
        "#define BBC_HOOK_GRANT_RW ((uint64_t)0x2ull)",
        "#define BBC_HOOK_MESSAGE_TEXT ((uint64_t)0x1ull)",
        "#define BBC_HOOK_MESSAGE_BINARY ((uint64_t)0x2ull)",
        "#define BBC_HOOK_TAG_PRIOR_TAIL ((uint16_t)0x0117u)",
        "#define BBC_HOOK_TAG_PRIOR_TAIL_SINCE \"2;not_stated\"",
    ] {
        assert!(lines.contains(&want), "hook.added.h states `{want}`");
    }
    for retired in ["0x115u", "0x119u"] {
        assert!(
            !added.contains(retired),
            "hook.added.h reuses no retired key ({retired})"
        );
    }
    assert!(!added.contains("PLANE"), "a hook knows no plane");
    assert_eq!(fp_text(added.as_bytes()), abi::hook::ADDITIONS_FP);
    assert_eq!(abi::hook::ADDITIONS_FP, 0x9daa_21c5_0de7_acdd);
    assert_eq!(
        fp_text(read("include/busbar/hook.h").as_bytes()),
        0x8bda_e828_0d43_a846,
        "the hook BASE section is untouched"
    );
    let line = format!(
        "hook.added revision=2 floor=1 minor=0 0x{:016x}",
        abi::hook::ADDITIONS_FP
    );
    for name in ["abi.frozen", "abi.pin"] {
        assert!(
            read(name).lines().any(|have| have == line),
            "{name} pins `{line}`"
        );
    }
}
