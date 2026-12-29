// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Additive ABI growth verification: frozen BASE fingerprints remain unchanged while core minor
//! (`REC_SEALED`) and per-kind added sections (plane r4, auth r2, hook r2) pin their computed hashes.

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
/// Core 2.2's generic fingerprint (`stamp::CORE_2_2_FP`), restated: the `generic.minor 2` revision line.
const CORE_2_2_FP: u64 = 0xc6e4_ff8c_d1b3_2340;
/// Core 2.3's generic fingerprint (`fp::GENERIC_FP`), restated: the `generic.minor 3` revision line.
const CORE_2_3_FP: u64 = 0xd42e_db20_86b0_4351;

/// `abi.frozen`'s fingerprint (`fp::fp_text`, whitespace skipped) after additive 1.6.0 auth/hook/plane extensions.
const ABI_FROZEN_FP: u64 = 0x07dd_2126_444d_9669;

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
const CORE_MINOR_AT_2_3: &str = "#define BBC_GENERIC_CORE_MINOR ((uint32_t)0x3u)";

/// The generic section with core 2.3's AnswerSlab lines taken back: the 2.2 section.
fn at_2_2() -> String {
    const SLAB_TYPES: [&str; 6] = [
        "bbc_generic_span",
        "bbc_generic_answer_slab",
        "bbc_generic_fact_slot",
        "bbc_generic_pair_slot",
        "bbc_generic_part_slot",
        "bbc_generic_usage_slot",
    ];
    const SLAB_STRUCT_DEFS: [&str; 6] = [
        "#define BBC_GENERIC_STRUCT_ANSWER_SLAB ",
        "#define BBC_GENERIC_STRUCT_FACT_SLOT ",
        "#define BBC_GENERIC_STRUCT_PAIR_SLOT ",
        "#define BBC_GENERIC_STRUCT_PART_SLOT ",
        "#define BBC_GENERIC_STRUCT_SPAN ",
        "#define BBC_GENERIC_STRUCT_USAGE_SLOT ",
    ];
    let raw = read("include/busbar/generic.h");
    let lines: Vec<&str> = raw.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        if lines[i] == "typedef struct {" {
            let start = i;
            while i < lines.len() && !lines[i].starts_with("} ") {
                i += 1;
            }
            let cname = lines
                .get(i)
                .and_then(|l| l.strip_prefix("} "))
                .and_then(|l| l.strip_suffix(';'))
                .unwrap_or("");
            let end = (i + 2).min(lines.len());
            if !SLAB_TYPES.contains(&cname) {
                out.extend_from_slice(&lines[start..end]);
            }
            i = end;
            continue;
        }
        let line = lines[i];
        i += 1;
        if line == CORE_MINOR_AT_2_3 {
            out.push(CORE_MINOR_AT_2_2);
        } else if line.starts_with("#define BBC_GENERIC_SLAB_")
            || line.starts_with("#define BBC_GENERIC_TAG_ANSWER_SLAB ")
            || SLAB_STRUCT_DEFS.iter().any(|p| line.starts_with(p))
        {
            continue;
        } else {
            out.push(line);
        }
    }
    out.join("\n")
}

/// The generic section with core 2.3 and core 2.2's lines taken back: the 2.1 section.
fn at_2_1() -> String {
    at_2_2()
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
/// AES_CBC_DECRYPT = 101); core 2.3 adds AnswerSlab over 2.2 without altering any existing item.
#[test]
fn core_2_2_adds_the_host_cbc_and_pbkdf2_sha512_algorithms_over_core_2_1() {
    assert_eq!(versions::CORE_MINOR, 3, "core speaks 2.3");
    assert_eq!(versions::CORE_CONTRACT.speaks.second, 3);
    let at22 = at_2_2();
    let lines_2_2: Vec<&str> = at22.lines().collect();
    assert!(lines_2_2.contains(&CORE_MINOR_AT_2_2));
    for added in CORE_2_2_ADDED {
        assert!(
            lines_2_2.contains(&added),
            "generic.h at 2.2 states `{added}`"
        );
    }
    assert_eq!(fp_text(at22.as_bytes()), CORE_2_2_FP);
    assert_eq!(fp_text(at_2_1().as_bytes()), CORE_2_1_FP);
    assert_ne!(GENERIC_FP, CORE_2_1_FP, "core 2.3 has its own fingerprint");
    assert_ne!(GENERIC_FP, CORE_2_2_FP, "core 2.3 has its own fingerprint");
    assert_eq!(GENERIC_FP, CORE_2_3_FP, "the core 2.3 fingerprint");
    let generic = read("include/busbar/generic.h");
    assert!(generic.lines().any(|l| l == CORE_MINOR_AT_2_3));
    assert!(generic.contains("#define BBC_GENERIC_TAG_ANSWER_SLAB ((uint16_t)0x0063u)"));
    assert!(generic.contains("#define BBC_GENERIC_SLAB_VERSION ((uint16_t)0x0001u)"));
}

/// Core 2.1 and 2.2 lines stay stamped so a dev Engine admits images using neither core 2.2 nor AnswerSlab.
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
        (abi::stamp::CORE_2_2_MINOR, abi::stamp::CORE_2_2_FP),
        (2, CORE_2_2_FP)
    );
    assert_eq!(
        versions::CORE_CONTRACT.stamped,
        &[
            versions::Line {
                version: versions::Version {
                    first: 2,
                    second: 1
                },
                wire: CORE_2_1_FP,
            },
            versions::Line {
                version: versions::Version {
                    first: 2,
                    second: 2
                },
                wire: CORE_2_2_FP,
            },
        ],
        "core 2.1 and 2.2 stay stamped so a dev Engine admits them"
    );
}

/// The frozen part of the pin is untouched, core 2.1 stays its revision line `generic.minor 1` in both files, and
/// core 2.2 and 2.3 are revision lines of abi.pin alone: abi.frozen stays pinned to ABI_FROZEN_FP.
#[test]
fn the_frozen_lines_stay_and_core_2_1_is_a_revision_line() {
    let minor = format!("generic.minor 1 0x{CORE_2_1_FP:016x}");
    let minor_2_2 = format!("generic.minor 2 0x{CORE_2_2_FP:016x}");
    let minor_2_3 = format!("generic.minor 3 0x{GENERIC_FP:016x}");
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
        assert_eq!(
            lines.contains(&minor_2_3.as_str()),
            name == "abi.pin",
            "core 2.3 is pinned in abi.pin only, as `{minor_2_3}`"
        );
    }
    assert_eq!(
        fp_text(read("abi.frozen").as_bytes()),
        ABI_FROZEN_FP,
        "abi.frozen matches ABI_FROZEN_FP (whitespace aside)"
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
    assert!(versions::revision_of(KindCode::Plane) >= release_revision);
    assert_eq!(abi::plane::F_MEMBER_REFUSAL_SINCE, release_revision);
    assert_eq!(abi::plane::CH_WATCH_SINCE, release_revision);
    assert_eq!(abi::plane::F_ASK_PENDING_SINCE, release_revision);
    assert_eq!(abi::plane::RQ_INLINE_TARGET_SINCE, release_revision);
}

/// Plane revision 5 adds D_ANSWER_SLAB while preserving revisions 2..=4 and the plane BASE fingerprint.
#[test]
fn plane_revision_4_adds_f_ask_pending_and_keeps_revisions_2_and_3() {
    assert_eq!(versions::revision_of(KindCode::Plane), 6);
    let added = read("include/busbar/plane.added.h");
    let lines: Vec<&str> = added.lines().collect();
    for want in [
        "#define BBC_PLANE_FB_VERIFY_MANIFEST ((uint64_t)0x80ull)",
        "#define BBC_PLANE_FB_VERIFY_MANIFEST_SINCE \"6\"",
        "#define BBC_PLANE_FC_CHALLENGE ((uint32_t)0xDu)",
        "#define BBC_PLANE_FC_CHALLENGE_SINCE \"6\"",
        "#define BBC_PLANE_F_ASK_PENDING ((uint32_t)0x20Fu)",
        "#define BBC_PLANE_F_ASK_PENDING_SINCE \"4\"",
        "#define BBC_PLANE_F_MEMBER_REFUSAL ((uint32_t)0x20Eu)",
        "#define BBC_PLANE_F_MEMBER_REFUSAL_SINCE \"4\"",
        "#define BBC_PLANE_RQ_INLINE_TARGET ((uint32_t)0x20u)",
        "#define BBC_PLANE_RQ_INLINE_TARGET_SINCE \"4\"",
        "#define BBC_PLANE_SIGHT_RAW_JSON ((uint32_t)0x1u)",
        "#define BBC_PLANE_SIGHT_RAW_JSON_SINCE \"6\"",
        "#define BBC_PLANE_SIGHT_STALE ((uint32_t)0x2u)",
        "#define BBC_PLANE_SIGHT_STALE_SINCE \"6\"",
        "#define BBC_PLANE_TAG_CANDIDATE_TARGET ((uint16_t)0x0208u)",
        "#define BBC_PLANE_TAG_CANDIDATE_TARGET_SINCE \"4;not_stated\"",
        "#define BBC_PLANE_TAG_CL_BODY_UNCHANGED ((uint16_t)0x0207u)",
        "#define BBC_PLANE_TAG_CL_BODY_UNCHANGED_SINCE \"4;not_stated\"",
        "#define BBC_PLANE_TAG_D_ANSWER_SLAB ((uint16_t)0x01D1u)",
        "#define BBC_PLANE_TAG_D_ANSWER_SLAB_SINCE \"5;not_stated\"",
        "#define BBC_PLANE_TAG_D_SINGLE_ASK ((uint16_t)0x01D0u)",
        "#define BBC_PLANE_TAG_D_SINGLE_ASK_SINCE \"4;not_stated\"",
        "#define BBC_PLANE_TAG_FINISH_CLOSED ((uint16_t)0x0209u)",
        "#define BBC_PLANE_TAG_FINISH_CLOSED_SINCE \"4;not_stated\"",
        "#define BBC_PLANE_TAG_TR_MANIFEST_DOC ((uint16_t)0x020Au)",
        "#define BBC_PLANE_TAG_TR_MANIFEST_DOC_SINCE \"6;not_stated\"",
        "#define BBC_PLANE_TAG_TR_MANIFEST_ITEM ((uint16_t)0x020Bu)",
        "#define BBC_PLANE_TAG_TR_MANIFEST_ITEM_SINCE \"6;not_stated\"",
        "#define BBC_PLANE_TAG_UP_BODY_UNCHANGED ((uint16_t)0x0206u)",
        "#define BBC_PLANE_TAG_UP_BODY_UNCHANGED_SINCE \"4;not_stated\"",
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
        "plane.added revision=6 floor=1 minor=0 0x{:016x}",
        abi::plane::ADDITIONS_FP
    );
    for name in ["abi.frozen", "abi.pin"] {
        assert!(
            read(name).lines().any(|have| have == line),
            "{name} pins `{line}`"
        );
    }
}

/// Transport revision 2 adds D_ANSWER_SLAB without touching the transport BASE section.
#[test]
fn transport_revision_2_adds_d_answer_slab() {
    assert_eq!(versions::revision_of(KindCode::Transport), 2);
    let added = read("include/busbar/transport.added.h");
    let lines: Vec<&str> = added.lines().collect();
    for want in [
        "#define BBC_TRANSPORT_TAG_D_ANSWER_SLAB ((uint16_t)0x018Au)",
        "#define BBC_TRANSPORT_TAG_D_ANSWER_SLAB_SINCE \"2;not_stated\"",
    ] {
        assert!(lines.contains(&want), "transport.added.h states `{want}`");
    }
    assert_eq!(fp_text(added.as_bytes()), abi::transport::ADDITIONS_FP);
    assert_eq!(
        fp_text(read("include/busbar/transport.h").as_bytes()),
        0x4d31_1699_dfb9_1ee3,
        "the transport BASE section is untouched"
    );
    let line = format!(
        "transport.added revision=2 floor=1 minor=0 0x{:016x}",
        abi::transport::ADDITIONS_FP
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
        "#define BBC_AUTH_FB_SETTLE ((uint64_t)0x80ull)",
        "#define BBC_AUTH_FB_SETTLE_SINCE \"2\"",
        "#define BBC_AUTH_STYLE_CHALLENGE ((uint64_t)0x10ull)",
        "#define BBC_AUTH_STYLE_CHALLENGE_SINCE \"2\"",
        "#define BBC_AUTH_STYLE_OUTBOUND_CHALLENGE ((uint64_t)0x20ull)",
        "#define BBC_AUTH_STYLE_OUTBOUND_CHALLENGE_SINCE \"2\"",
        "#define BBC_AUTH_TAG_CHALLENGE_BODY ((uint16_t)0x0147u)",
        "#define BBC_AUTH_TAG_CHALLENGE_BODY_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_CHALLENGE_FIELD ((uint16_t)0x0146u)",
        "#define BBC_AUTH_TAG_CHALLENGE_FIELD_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_CHALLENGE_STATUS ((uint16_t)0x0145u)",
        "#define BBC_AUTH_TAG_CHALLENGE_STATUS_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_D_CHALLENGE_STATUS ((uint16_t)0x018Eu)",
        "#define BBC_AUTH_TAG_D_CHALLENGE_STATUS_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_L_CHALLENGE ((uint16_t)0x012Cu)",
        "#define BBC_AUTH_TAG_L_CHALLENGE_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_L_CHALLENGE_STATUS ((uint16_t)0x012Eu)",
        "#define BBC_AUTH_TAG_L_CHALLENGE_STATUS_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_L_PRIOR_GRANT ((uint16_t)0x012Du)",
        "#define BBC_AUTH_TAG_L_PRIOR_GRANT_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_O_CHALLENGE ((uint16_t)0x0139u)",
        "#define BBC_AUTH_TAG_O_CHALLENGE_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_O_CHALLENGE_STATUS ((uint16_t)0x013Au)",
        "#define BBC_AUTH_TAG_O_CHALLENGE_STATUS_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_SETTLE_CTX ((uint16_t)0x0148u)",
        "#define BBC_AUTH_TAG_SETTLE_CTX_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_SETTLE_FIELD ((uint16_t)0x014Cu)",
        "#define BBC_AUTH_TAG_SETTLE_FIELD_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_S_CONTEXT ((uint16_t)0x014Au)",
        "#define BBC_AUTH_TAG_S_CONTEXT_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_S_FIELD ((uint16_t)0x014Bu)",
        "#define BBC_AUTH_TAG_S_FIELD_SINCE \"2;not_stated\"",
        "#define BBC_AUTH_TAG_S_STATUS ((uint16_t)0x0149u)",
        "#define BBC_AUTH_TAG_S_STATUS_SINCE \"2;not_stated\"",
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

/// Hook revision 2 adds `STAGE_SEND`, send/output signal keys, and `PRIOR_TAIL` without modifying the BASE section.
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
        "#define BBC_HOOK_TAG_RSP_HEADER ((uint16_t)0x0118u)",
        "#define BBC_HOOK_TAG_RSP_HEADER_SINCE \"2;not_stated\"",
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
    assert_eq!(abi::hook::ADDITIONS_FP, 0x62da_4a86_dee8_1d9f);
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
