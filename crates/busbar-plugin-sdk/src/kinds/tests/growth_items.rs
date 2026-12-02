// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 1.6 boundary growth (ARCH E01, frozen in `E01-NAMES`): every new item has its frozen number and lies in
//! its kind's range, and every item the growth replaces is on its kind's retired list. The second half stays red
//! until the retire phase removes the old items from their blocks.

use crate::{auth, export, hook, plane, secret, store, transport};

/// Call records: 0x0100..=0x017F and 0x0200..=0x3FFF (interface revision D.2).
fn is_call(tag: u16) -> bool {
    (0x0100..=0x017F).contains(&tag) || (0x0200..=0x3FFF).contains(&tag)
}

/// Describe items: 0x0180..=0x01FF and 0x4000..=0x4FFF (interface revision D.2).
fn is_describe(tag: u16) -> bool {
    (0x0180..=0x01FF).contains(&tag) || (0x4000..=0x4FFF).contains(&tag)
}

fn check(
    kind: &str,
    list: &[u16],
    retired: &[u16],
    call: &[(&str, u16, u16)],
    describe: &[(&str, u16, u16)],
) {
    for &(name, got, frozen) in call {
        assert_eq!(got, frozen, "{kind}::{name} has its frozen number");
        assert!(
            is_call(got),
            "{kind}::{name} {got:#06x} lies in the call-record range"
        );
        assert!(list.contains(&got), "{kind}::{name} is a declared tag");
        assert!(!retired.contains(&got), "{kind}::{name} is not retired");
    }
    for &(name, got, frozen) in describe {
        assert_eq!(got, frozen, "{kind}::{name} has its frozen number");
        assert!(
            is_describe(got),
            "{kind}::{name} {got:#06x} lies in the describe range"
        );
        assert!(list.contains(&got), "{kind}::{name} is a declared tag");
        assert!(!retired.contains(&got), "{kind}::{name} is not retired");
    }
}

#[test]
fn every_growth_item_has_its_frozen_number_in_its_kind_range() {
    use plane::tag as p;
    check(
        "plane",
        p::LIST,
        plane::RETIRED_TAGS,
        &[
            ("I_ISSUE_FOR_RESOURCE", p::I_ISSUE_FOR_RESOURCE, 0x0154),
            ("I_ISSUED", p::I_ISSUED, 0x0155),
            ("IR_RESOURCE", p::IR_RESOURCE, 0x0156),
            ("IR_RECORD", p::IR_RECORD, 0x0157),
            ("CAT_MEMBER", p::CAT_MEMBER, 0x0158),
            ("T_PROTOCOL", p::T_PROTOCOL, 0x0159),
            ("RF_CONNECT_URL", p::RF_CONNECT_URL, 0x015A),
            ("PROJECT_FIELD", p::PROJECT_FIELD, 0x015B),
            ("CONTENT", p::CONTENT, 0x015C),
            ("CREDENTIAL", p::CREDENTIAL, 0x0179),
            ("CREDENTIAL_ANS", p::CREDENTIAL_ANS, 0x017A),
        ],
        &[
            ("D_ROOT_TERM", p::D_ROOT_TERM, 0x019E),
            ("D_ADOPTS_ROOT", p::D_ADOPTS_ROOT, 0x019F),
            ("AR_FROM", p::AR_FROM, 0x01A0),
            ("AR_INTO", p::AR_INTO, 0x01A1),
            ("D_ROUTE_CALLER", p::D_ROUTE_CALLER, 0x01A2),
            ("D_WANT_KEY", p::D_WANT_KEY, 0x01A3),
            ("D_FACT_KEY", p::D_FACT_KEY, 0x01A4),
            ("D_REFUSAL_ENVELOPE", p::D_REFUSAL_ENVELOPE, 0x01A5),
            ("D_PROJECT_KEY", p::D_PROJECT_KEY, 0x01A6),
            ("D_CONTENT_TYPE", p::D_CONTENT_TYPE, 0x01A7),
        ],
    );
    assert_eq!(
        (
            plane::CALLER_HOLDER,
            plane::CALLER_ANYONE,
            plane::CALLER_SIGNED
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (plane::ISSUE_ONCE, plane::MAX_ISSUED_RECORD, plane::P_ISSUED),
        (1, 65_536, 0x400_0000)
    );
    assert_eq!((plane::FK_TEXT, plane::FK_LABEL), (1, 2));
    // The record-attribute bits are new KeyDeclRec flags: they share none with the bits before.
    assert_eq!((plane::FK_CORE_SERVED, plane::FK_CORE_NAMED), (4, 8));
    assert_eq!(
        (plane::FACT_KEY_FIRST, plane::FACT_KEY_LAST),
        (0x300, 0x3FF)
    );
    assert_eq!(
        (
            plane::W_MEMBER,
            plane::W_NEEDS,
            plane::W_STICKY,
            plane::W_SIGHT
        ),
        (0x106, 0x107, 0x108, 0x109)
    );
    assert_eq!((plane::FC_RETRY_ELSEWHERE, plane::FC_MEMBER_DOWN), (11, 12));
    // P_ISSUED is a new FROM_CORE bit: it shares none with the bits before it.
    for bit in [
        plane::P_LOOKUP,
        plane::P_STORE_FAILED,
        plane::P_TIMER,
        plane::P_ENTITLE,
        plane::P_RENDEZVOUS,
        plane::P_RV_FAILED,
        plane::P_MINTED,
        plane::P_SIGNED,
        plane::P_CONNECT,
        plane::P_SIGNAL,
        plane::P_CLIENT_GONE,
        plane::P_COMMITTED,
        plane::P_TRUST,
        plane::P_CHANNEL,
        plane::P_OBSERVED,
        plane::P_EXHAUSTED,
        plane::P_WORK,
        plane::P_JUDGED,
    ] {
        assert_eq!(bit & plane::P_ISSUED, 0, "P_ISSUED is a bit of its own");
    }
    // Every piece flag (P_*), the retired names whose bits stay reserved included, is one bit of its own: no two
    // share a bit. Together they fill the whole u32 word (P_PUSH 0x8000_0000 took the last free bit), so the next
    // FROM_CORE piece is an ADDED record with its own word, never another P_* bit.
    let flags: [(&str, u32); 32] = [
        ("P_HEAD", plane::P_HEAD),
        ("P_BODY", plane::P_BODY),
        ("P_END", plane::P_END),
        ("P_TRAILERS", plane::P_TRAILERS),
        ("P_ERROR", plane::P_ERROR),
        ("P_TEXT", plane::P_TEXT),
        ("P_BINARY", plane::P_BINARY),
        ("P_FIN", plane::P_FIN),
        ("P_LOOKUP", plane::P_LOOKUP),
        ("P_STORE_FAILED", plane::P_STORE_FAILED),
        ("P_TIMER", plane::P_TIMER),
        ("P_ENTITLE", plane::P_ENTITLE),
        ("P_RENDEZVOUS", plane::P_RENDEZVOUS),
        ("P_RV_FAILED", plane::P_RV_FAILED),
        ("P_MINTED", plane::P_MINTED),
        ("P_SIGNED", plane::P_SIGNED),
        ("P_CONNECT", plane::P_CONNECT),
        ("P_SIGNAL", plane::P_SIGNAL),
        ("P_CLIENT_GONE", plane::P_CLIENT_GONE),
        ("P_COMMITTED", plane::P_COMMITTED),
        ("P_TRUST", plane::P_TRUST),
        ("P_CHANNEL", plane::P_CHANNEL),
        ("P_OBSERVED", plane::P_OBSERVED),
        ("P_EXHAUSTED", plane::P_EXHAUSTED),
        ("P_WORK", plane::P_WORK),
        ("P_JUDGED", plane::P_JUDGED),
        ("P_ISSUED", plane::P_ISSUED),
        ("P_SET", plane::P_SET),
        ("P_ENDING", plane::P_ENDING),
        ("P_LOW_BALANCE", plane::P_LOW_BALANCE),
        ("P_CREDENTIAL", plane::P_CREDENTIAL),
        ("P_PUSH", plane::P_PUSH),
    ];
    let mut seen = 0u32;
    for (name, bit) in flags {
        assert_eq!(bit.count_ones(), 1, "{name} {bit:#x} is exactly one bit");
        assert_eq!(
            seen & bit,
            0,
            "{name} {bit:#x} shares its bit with another P_*"
        );
        seen |= bit;
    }
    assert_eq!(
        seen,
        u32::MAX,
        "the 32 P_* flags fill the piece-flag word: the next FROM_CORE piece is an ADDED record with its own word"
    );

    use auth::tag as a;
    check(
        "auth",
        a::LIST,
        auth::RETIRED_TAGS,
        &[
            ("V_METHOD", a::V_METHOD, 0x0119),
            ("V_URL", a::V_URL, 0x011A),
            ("V_FIELD", a::V_FIELD, 0x011B),
            ("RSP_FIELD", a::RSP_FIELD, 0x010C),
            ("RSP_STATUS", a::RSP_STATUS, 0x010D),
        ],
        &[
            ("D_CHALLENGE", a::D_CHALLENGE, 0x0186),
            ("D_CARRIER", a::D_CARRIER, 0x0187),
            ("DC_FIELD", a::DC_FIELD, 0x0188),
            ("DC_SCHEME", a::DC_SCHEME, 0x0189),
            ("D_SERVE_PUBLIC", a::D_SERVE_PUBLIC, 0x018A),
            ("D_STYLE_SCHEMA", a::D_STYLE_SCHEMA, 0x018B),
            ("D_JUDGE_CREDENTIAL", a::D_JUDGE_CREDENTIAL, 0x018C),
            ("D_RESPONDER", a::D_RESPONDER, 0x018D),
        ],
    );
    assert_eq!(
        (auth::VF_AUDIENCE, auth::VF_BOUND, auth::VF_LIVE_UNTIL),
        (0x105, 0x106, 0x107)
    );
    for fact in [
        auth::F_CACHE_S,
        auth::F_EXPIRES_AT_S,
        auth::F_NEXT_REFRESH_S,
        auth::F_NOW_S,
        auth::F_MIN_VALID_S,
    ] {
        assert!(![auth::VF_AUDIENCE, auth::VF_BOUND, auth::VF_LIVE_UNTIL].contains(&fact));
    }
    assert_eq!(
        (
            auth::CF_HEADER,
            auth::CF_QUERY,
            auth::CF_COOKIE,
            auth::CF_PROOF
        ),
        (1, 2, 3, 1)
    );
    assert_eq!(auth::SP_WELL_KNOWN, 1);

    use hook::tag as h;
    check(
        "hook",
        h::LIST,
        hook::RETIRED_TAGS,
        &[
            ("C_MEMBER", h::C_MEMBER, 0x010C),
            ("C_TAG_PAIR", h::C_TAG_PAIR, 0x010D),
            ("P_FIELD", h::P_FIELD, 0x0115),
            ("CONTENT", h::CONTENT, 0x0116),
        ],
        &[],
    );
    assert_eq!(
        (hook::S_CONTENT_TYPE, hook::S_STAGE_MEMBER, hook::S_GROUP),
        (0x116, 0x117, 0x118)
    );

    use transport::tag as t;
    check(
        "transport",
        t::LIST,
        transport::RETIRED_TAGS,
        &[],
        &[
            ("D_SCHEME", t::D_SCHEME, 0x0183),
            ("D_UPGRADE_WORD", t::D_UPGRADE_WORD, 0x0184),
            ("D_MESSAGES", t::D_MESSAGES, 0x0185),
            ("D_OWNED_HEAD", t::D_OWNED_HEAD, 0x0186),
            ("D_IDLE", t::D_IDLE, 0x0187),
        ],
    );
    assert_eq!((transport::SCH_TLS, transport::SCH_DATAGRAM), (1, 2));

    use secret::tag as s;
    check(
        "secret",
        s::LIST,
        secret::RETIRED_TAGS,
        &[],
        &[("D_RESOLVES_OFFLINE", s::D_RESOLVES_OFFLINE, 0x0182)],
    );
    // The idle notice is a piece of its own, outside every other piece and flag.
    assert_eq!(transport::E_IDLE, 256);
    assert_eq!(
        transport::E_IDLE
            & (transport::E_TOGETHER
                | transport::E_RESET
                | transport::E_REFUSE
                | transport::E_CLOSE
                | transport::E_CONSUMED
                | transport::E_REFUSE_HEAD_SENT),
        0
    );

    assert_eq!(store::R0_ROW, 8);
    assert_eq!(crate::need::op::APPEND, 10);
    let _ = export::KIND;
}

type RetiredRow<'a> = (&'a str, &'a [u16], &'a [(&'a str, u16)]);

/// The retire phase: each tag the growth replaces is on its kind's retired list, its number reserved forever
/// (D9). Red until the old items leave their blocks.
#[test]
fn every_replaced_tag_is_retired() {
    let expect: &[RetiredRow<'_>] = &[
        (
            "plane",
            plane::RETIRED_TAGS,
            &[
                ("UP_* 0x0107", 0x0107),
                ("UP_* 0x0108", 0x0108),
                ("UP_* 0x0109", 0x0109),
                ("CAT_MODEL", 0x0115),
                ("MINT", 0x011D),
                ("MINTED", 0x011E),
                ("CONNECT", 0x0121),
                ("CONNECT_ANS", 0x0122),
                ("MT_SCOPE", 0x0126),
                ("MT_AUDIENCE", 0x0127),
                ("CN_UPSTREAM", 0x0128),
                ("CN_RETURN_TO", 0x0129),
                ("MT_PREFIX", 0x014F),
                ("MT_RECORD", 0x0150),
                ("RESOURCE_DIALECT", 0x016E),
                ("RESOURCE_MODEL", 0x016F),
                ("RESOURCE_POOL", 0x0172),
                ("D_DIALECT", 0x0181),
                ("D_DIALECT_AUTH", 0x0186),
                ("DA_KEY_HEADER", 0x0187),
                ("DA_OWN_HEADER", 0x0188),
                ("DA_PASSTHROUGH_HEADER", 0x0189),
                ("DA_FAMILY", 0x018A),
                ("DA_SIGN_SERVICE", 0x018B),
                ("DA_REGION_AFTER", 0x018C),
                ("DA_REGION_DEFAULT", 0x018D),
                ("D_ROUTE_CRED_HEADER", 0x018E),
                ("D_ROUTE_CHALLENGE", 0x019B),
            ],
        ),
        (
            "auth",
            auth::RETIRED_TAGS,
            &[
                ("D_CRED_HEADER", 0x0180),
                ("L_CODE_CHALLENGE", 0x0129),
                ("L_CODE_VERIFIER", 0x012B),
            ],
        ),
        (
            "hook",
            hook::RETIRED_TAGS,
            &[("C_MODEL", 0x0101), ("B_POOL", 0x010B)],
        ),
    ];
    let mut missing = Vec::new();
    for &(kind, retired, tags) in expect {
        for &(name, tag) in tags {
            if !retired.contains(&tag) {
                missing.push(format!("{kind}::{name} {tag:#06x}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "not yet retired: {}",
        missing.join(", ")
    );
}

/// DESIGN-REVIEW E01-C4: the legacy-class map migrate reads, in the plane's describe range.
#[test]
fn legacy_class() {
    use plane::tag as p;
    for (name, got, frozen) in [
        ("D_LEGACY_CLASS", p::D_LEGACY_CLASS, 0x01A8),
        ("LG_FROM", p::LG_FROM, 0x01A9),
        ("LG_CLASS", p::LG_CLASS, 0x01AA),
    ] {
        assert_eq!(got, frozen, "plane::{name}");
        assert!(is_describe(got) && p::LIST.contains(&got), "plane::{name}");
    }
}

/// DESIGN-REFINE section 14: a route's entry-span name, the next free number after LG_CLASS.
#[test]
fn plane_route_span() {
    use plane::tag as p;
    assert_eq!(p::D_ROUTE_SPAN, 0x01AB);
    assert!(is_describe(p::D_ROUTE_SPAN) && p::LIST.contains(&p::D_ROUTE_SPAN));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_ROUTE_SPAN));
    assert_ne!(p::D_ROUTE_SPAN, p::LG_CLASS);
}

/// PS-8 (DECISIONS-LOG 20 Nov 08:40): the retention bound a plane states for its LK_RETAIN records, the next
/// free number after D_ROUTE_SPAN; LK_RETAIN is the next free LK_* bit.
#[test]
fn plane_retain_max() {
    use plane::tag as p;
    assert_eq!(p::D_RETAIN_MAX, 0x01AC);
    assert!(is_describe(p::D_RETAIN_MAX) && p::LIST.contains(&p::D_RETAIN_MAX));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_RETAIN_MAX));
    assert_eq!(plane::LK_RETAIN, 8);
    assert_eq!(
        plane::LK_RETAIN & (plane::LK_PREFIX | plane::LK_CALLER | plane::LK_CHAIN),
        0
    );
}

/// DESIGN-REFINE MONEY-DECLARED-UNITS: a route's money units, the next free number after D_REQUIRES_SECTION
/// (first landed keeps its number; the batch numbering was not taken: numbers are never renumbered).
#[test]
fn plane_route_charges() {
    use plane::tag as p;
    assert_eq!(p::D_ROUTE_CHARGES, 0x01B3);
    assert!(is_describe(p::D_ROUTE_CHARGES) && p::LIST.contains(&p::D_ROUTE_CHARGES));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_ROUTE_CHARGES));
    assert_ne!(p::D_ROUTE_CHARGES, p::D_ROUTE_SPAN);
    assert_ne!(p::D_ROUTE_CHARGES, p::D_RETAIN_MAX);
}

/// D6: the plane's mount, the path of the one protected resource it is, the next free number after
/// D_ROUTE_CHARGES.
#[test]
fn plane_mount() {
    use plane::tag as p;
    assert_eq!(p::D_MOUNT, 0x01B4);
    assert!(is_describe(p::D_MOUNT) && p::LIST.contains(&p::D_MOUNT));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_MOUNT));
    assert_ne!(p::D_MOUNT, p::D_RETAIN_MAX);
    assert_ne!(p::D_MOUNT, p::D_ROUTE_CHARGES);
}

/// OBS-HEADER-ENTRY: the head-field rules of the entry-span choice, the next free numbers after
/// D_ROUTE_SPAN and D_RETAIN_MAX, as landed first (numbers are never renumbered).
#[test]
fn plane_head_span() {
    use plane::tag as p;
    for (name, got, frozen) in [
        ("D_HEAD_SPAN", p::D_HEAD_SPAN, 0x01AD),
        ("HS_FIELD", p::HS_FIELD, 0x01AE),
        ("HS_PREFIX", p::HS_PREFIX, 0x01AF),
        ("HS_SPAN", p::HS_SPAN, 0x01B0),
        ("HS_ROUTE", p::HS_ROUTE, 0x01B1),
    ] {
        assert_eq!(got, frozen, "plane::{name}");
        assert!(is_describe(got) && p::LIST.contains(&got), "plane::{name}");
        assert!(!plane::RETIRED_TAGS.contains(&got), "plane::{name}");
    }
}

/// ENGINE-DESCRIBE-REQUIRES-SECTION: the config section a described plane requires, the next free number
/// after HS_ROUTE (ABI numbers are frozen: nothing before it moved).
#[test]
fn plane_requires_section() {
    use plane::tag as p;
    assert_eq!(p::D_REQUIRES_SECTION, 0x01B2);
    assert!(is_describe(p::D_REQUIRES_SECTION) && p::LIST.contains(&p::D_REQUIRES_SECTION));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_REQUIRES_SECTION));
    assert_eq!(p::HS_ROUTE, 0x01B1);
}

/// DESIGN-REVIEW E01-C11: the member-group position, beside D_UPSTREAM_PATH in the wide describe range.
#[test]
fn group_path() {
    use plane::tag as p;
    assert_eq!(p::D_GROUP_PATH, 0x4003);
    assert!(is_describe(p::D_GROUP_PATH) && p::LIST.contains(&p::D_GROUP_PATH));
    assert_eq!(
        plane::CARRIER_DATAGRAM,
        4,
        "a rename moves no number (E01-C12)"
    );
}

/// DESIGN-REVIEW E01-C7: the hook view names no plane; 0x119 is reserved, never reused.
#[test]
fn hook_view_names_no_plane() {
    assert!(hook::RETIRED_VALUES.contains(&("S_PLANE", 0x119)));
    for key in [
        hook::S_CONTENT_TYPE,
        hook::S_STAGE_MEMBER,
        hook::S_GROUP,
        hook::S_ROUTING_POLICY,
    ] {
        assert!(hook::RETIRED_VALUES.iter().all(|(_, v)
/// Plane revision 5 (owner ruling R6.15 (ii)): the F4 ask word F_ASK_PENDING takes 0x20F, the next free fact number
/// after F_MEMBER_REFUSAL 0x20E; it is ADDED (since 5), never retired, and collides with no live fact or want.
#[test]
fn the_ask_pending_word_takes_the_next_free_fact_number() {
    assert_eq!(plane::F_ASK_PENDING, 0x20F);
    assert_eq!(plane::F_ASK_PENDING_SINCE, 5);
    for live in [
        plane::F_NAMED_UNIT,
        plane::F_PROBE_OK,
        plane::F_TRANSLATION_FROM,
        plane::F_TRANSLATION_TO,
        plane::F_MEMBER_REFUSAL,
        plane::W_PROVIDER,
        plane::W_NEEDS,
    ] {
        assert_ne!(plane::F_ASK_PENDING, live);
    }
    assert!(
        plane::RETIRED_VALUES
            .iter()
            .all(|(_, v)| *v != plane::F_ASK_PENDING)
    );
}
| *v != key));
    }
}

/// DESIGN-REVIEW E01-C9: a challenge may hold only `{public_url}` and `{mount}`.
#[test]
fn challenge_placeholders() {
    for ok in [
        "Scheme realm=\"x\"",
        "Scheme realm=\"{public_url}\"",
        "Scheme doc=\"{public_url}/x{mount}\"",
    ] {
        assert!(auth::challenge_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "Scheme aud=\"{audience}\"",
        "Scheme x=\"{mount\"",
        "Scheme x=\"}\"",
        "Scheme x=\"{{mount}}\"",
    ] {
        assert!(!auth::challenge_ok(bad), "{bad}");
    }
    assert!(!auth::challenge_ok(&"a".repeat(257)));
}

/// DESIGN-REFINE R1: the legacy table head, a tag of its own beside every R0 tag.
#[test]
fn store_legacy_head() {
    assert_eq!(store::R0_HEAD, 9);
    for tag in [
        store::R0_SUMMARY,
        store::R0_KEY,
        store::R0_CREDENTIAL,
        store::R0_REVISION,
        store::R0_DENY,
        store::R0_USAGE,
        store::R0_METERING,
        store::R0_AUDIT,
        store::R0_ROW,
    ] {
        assert_ne!(tag, store::R0_HEAD);
    }
}

/// Designer ruling 3 (board M17): the atomic-commit describe fact has its frozen bit, a bit of its own beside
/// every store describe fact before it.
#[test]
fn store_atomic_commit_fact() {
    assert_eq!(store::FB_ATOMIC_COMMIT, 0b100);
    for bit in [store::F_BLOCKING_FILE, store::FB_EPHEMERAL] {
        assert_eq!(
            bit & store::FB_ATOMIC_COMMIT,
            0,
            "FB_ATOMIC_COMMIT is a bit of its own"
        );
    }
}

/// DESIGN-REFINE section 13: Target.flags TGT_CALLER_OWNED, distinct from TGT_SIGHT.
#[test]
fn target_caller_owned() {
    assert_eq!(plane::TGT_CALLER_OWNED, 2);
    assert_ne!(plane::TGT_CALLER_OWNED, plane::TGT_SIGHT);
}

/// DESIGN-REFINE section 23: `need::op::CHILD` (the one child request an instance's configuration grants) has
/// its frozen number, distinct from every other op.
#[test]
fn need_child() {
    use crate::need::op;
    assert_eq!(op::CHILD, 11);
    for other in [
        op::OPEN,
        op::STARTTLS,
        op::WRITE,
        op::READ,
        op::CLOSE,
        op::FETCH,
        op::SECRET,
        op::RECORD,
        op::DIRECTORY,
        op::APPEND,
    ] {
        assert_ne!(other, op::CHILD, "op {other} is not CHILD");
    }
}

/// MIGRATE-INTERFACE M3: `D_FORMATS` is a common describe item with its frozen number, distinct from every other
/// common tag and from every retired one; `FMT_CHECK_SETTLES` is flags bit 1 and the one known flag.
#[test]
fn common_formats() {
    use crate::records::{FMT_CHECK_SETTLES, FMT_KNOWN, FormatsRec, tag};
    assert_eq!(tag::D_FORMATS, 0x004E);
    const {
        assert!(
            tag::D_FORMATS < 0x0100,
            "a common tag lies below the kind ranges"
        );
    }
    for other in [
        tag::TEXT,
        tag::FAIL,
        tag::TOKEN,
        tag::NEED,
        tag::NEED_RES,
        tag::FACT,
        tag::FACT_TEXT,
        tag::PAIR,
        tag::INSTANCE,
        tag::CONFIG,
        tag::CORE_CFG,
        tag::ERROR,
        tag::D_METHODS,
        tag::D_FACTS,
        tag::D_SCHEMA,
        tag::D_MAX_OUT,
        tag::D_CEILING,
        tag::D_SECRET_PATH,
        tag::D_TRUST_PATH,
        tag::D_METRIC,
        tag::D_REF_PATH,
        tag::D_ERRORS,
        tag::METRIC,
        tag::REC_PRED,
        tag::REC_PUT,
        tag::REC_DEL,
        tag::ENDPOINT,
    ] {
        assert_ne!(other, tag::D_FORMATS, "{other:#06x} is not D_FORMATS");
    }
    assert!(!tag::RETIRED.contains(&tag::D_FORMATS));
    assert_eq!(size_of::<FormatsRec>(), 24);
    assert_eq!(FMT_CHECK_SETTLES, 2);
    assert_eq!(FMT_KNOWN, FMT_CHECK_SETTLES | crate::records::FMT_NARRATES);
}

/// INTERFACE-MOVE row 17 (row 13 folded in): `D_ENDPOINT_PATH` is a common describe item, the next free number of
/// the describe range after D_FORMATS, never a retired one; its body is the 8-byte EndpointPathRec + pointer; the
/// two purpose words are fetch 1 and browser-redirect 2; the bound is 16; an OK answer may carry it.
#[test]
fn common_endpoint_path() {
    use crate::records::{ENDPOINT_PATH_MAX, EndpointPathRec, endpoint_purpose, tag};
    assert_eq!(tag::D_ENDPOINT_PATH, 0x004F);
    assert_eq!(tag::D_ENDPOINT_PATH, tag::D_FORMATS + 1);
    assert!(!tag::RETIRED.contains(&tag::D_ENDPOINT_PATH));
    assert_eq!(size_of::<EndpointPathRec>(), 8);
    assert_eq!(
        (endpoint_purpose::FETCH, endpoint_purpose::BROWSER_REDIRECT),
        (1, 2)
    );
    assert_eq!(ENDPOINT_PATH_MAX, 16);
    #[cfg(feature = "host")]
    assert!(crate::host_side::answer::top_level(tag::D_ENDPOINT_PATH).is_ok());
}

/// D295: `BOOT_LINE` is a common answer tag with its frozen number, distinct from every other common tag and
/// from every retired one; its body is the 8-byte BootLineRec; `FMT_NARRATES` is flags bit 2 and `OPEN_NARRATE`
/// is open flag bit 1, beside `OPEN_DRY_RUN`.
#[test]
fn common_boot_line() {
    use crate::plugin::{OPEN_DRY_RUN, OPEN_NARRATE};
    use crate::records::{
        BOOT_LINE_INFO, BOOT_LINE_STDERR, BootLineRec, FMT_CHECK_SETTLES, FMT_KNOWN, FMT_NARRATES,
        tag,
    };
    assert_eq!(tag::BOOT_LINE, 0x0076);
    for other in [
        tag::TEXT,
        tag::FAIL,
        tag::TOKEN,
        tag::NEED,
        tag::NEED_RES,
        tag::FACT,
        tag::FACT_TEXT,
        tag::PAIR,
        tag::INSTANCE,
        tag::CONFIG,
        tag::CORE_CFG,
        tag::ERROR,
        tag::D_FORMATS,
        tag::METRIC,
        tag::REC_PRED,
        tag::REC_PUT,
        tag::REC_DEL,
        tag::ENDPOINT,
    ] {
        assert_ne!(other, tag::BOOT_LINE, "{other:#06x} is not BOOT_LINE");
    }
    assert!(!tag::RETIRED.contains(&tag::BOOT_LINE));
    assert_eq!(size_of::<BootLineRec>(), 8);
    assert_eq!((BOOT_LINE_STDERR, BOOT_LINE_INFO), (1, 2));
    assert_eq!(FMT_NARRATES, 4);
    assert_eq!(FMT_KNOWN & FMT_NARRATES, FMT_NARRATES);
    assert_eq!(FMT_NARRATES & FMT_CHECK_SETTLES, 0);
    assert_eq!(OPEN_NARRATE, 2);
    assert_eq!(OPEN_NARRATE & OPEN_DRY_RUN, 0);
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 2): the plane's output document type (describe), the
/// output record of a `piece` answer and the request want bit, each the next free number of its range,
/// and the hook stage an output decide call states.
#[test]
fn output_gate_items() {
    use plane::tag as p;
    assert_eq!(p::D_OUTPUT_CONTENT_TYPE, 0x01B5);
    assert!(is_describe(p::D_OUTPUT_CONTENT_TYPE) && p::LIST.contains(&p::D_OUTPUT_CONTENT_TYPE));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_OUTPUT_CONTENT_TYPE));
    assert_eq!(p::OUTPUT, 0x0176);
    assert!(is_call(p::OUTPUT) && p::LIST.contains(&p::OUTPUT));
    assert!(!plane::RETIRED_TAGS.contains(&p::OUTPUT));
    assert_ne!(p::OUTPUT, p::CONTENT);
    assert_eq!(plane::RQ_OUTPUT, 8);
    assert_eq!(
        plane::RQ_OUTPUT & (plane::RQ_PROJECT | plane::RQ_RECOVERY | plane::RQ_AFFINITY),
        0
    );
    assert_eq!(hook::STAGE_OUTPUT, 4);
    assert!(
        ![
            hook::STAGE_CANDIDATE,
            hook::STAGE_ROUTING,
            hook::STAGE_RESPONSE
        ]
        .contains(&hook::STAGE_OUTPUT)
    );
}

/// GENERIC-UNITS: the request cap is named by the plane (`PROJECT_FIELD`), never by the contract. 0x103 (the
/// want), 0x16 (the projection key) and bit 0 of the hook request flags are reserved, never reused.
#[test]
fn the_request_cap_numbers_are_retired_and_never_reused() {
    assert!(plane::RETIRED_VALUES.contains(&("W_MAX_TOKENS", 0x103)));
    // 0x100 was W_MODEL (the member a request names is W_MEMBER 0x106): reserved, never reused.
    assert!(plane::RETIRED_VALUES.contains(&("W_MODEL", 0x100)));
    assert_ne!(plane::W_MEMBER, 0x100);
    assert!(crate::fail::fact::RETIRED_VALUES.contains(&("PJ_MAX_TOKENS", 0x16)));
    for live in [
        plane::W_STREAM,
        plane::W_UPSTREAM,
        plane::W_MEMBER,
        plane::W_NEEDS,
        plane::W_STICKY,
        plane::W_SIGHT,
    ] {
        assert!(plane::RETIRED_VALUES.iter().all(|(_, v)| *v != live));
    }
}

/// PT2b F12: the plane kind's wants and facts are generic. The wants and facts with one plane's meaning (a
/// capability word, the older sticky name W_AFFINITY, the member fact that was F_MODEL, an agent task id) are
/// retired: a plane states its own facts under a `D_FACT_KEY` it declares (0x300..=0x3FF). Their numbers are on
/// the retired list and never reused; the generic wants and facts stay live.
#[test]
fn the_plane_specific_wants_and_facts_are_retired_and_never_reused() {
    for retired in [
        ("W_CAPABILITY", 0x102),
        ("W_AFFINITY", 0x105),
        ("F_MEMBER", 0x200),
        ("F_TASK_ID", 0x206),
    ] {
        assert!(plane::RETIRED_VALUES.contains(&retired), "{retired:?}");
    }
    for live in [
        plane::W_STREAM,
        plane::W_UPSTREAM,
        plane::W_MEMBER,
        plane::W_NEEDS,
        plane::W_STICKY,
        plane::W_SIGHT,
        plane::W_PROVIDER,
        plane::F_NAMED_UNIT,
        plane::F_PROBE_OK,
        plane::F_TRANSLATION_FROM,
        plane::F_TRANSLATION_TO,
        plane::F_MEMBER_REFUSAL,
    ] {
        assert!(
            plane::RETIRED_VALUES.iter().all(|(_, v)| *v != live),
            "{live:#x}"
        );
    }
}

/// GENERIC-UNITS: unit 2 was `UNIT_TOKENS`, retired and never reused. SDK rc.2 (money ruling): the plane's
/// units and its `D_UNIT_SUM` 0x01C8 are retired with its money records; a total of ledger things is the
/// generic `D_LEDGER_SUM` any kind names.
#[test]
fn the_token_unit_is_retired_and_never_reused() {
    assert!(plane::RETIRED_VALUES.contains(&("UNIT_TOKENS", 2)));
    assert!(plane::RETIRED_TAGS.contains(&0x01C8));
    assert!(!plane::tag::LIST.contains(&0x01C8));
    assert!(crate::versions::COMMON.contains(&crate::records::tag::D_LEDGER_SUM));
}

/// D-MEDIA-GENERIC-PATH (media sessions as a declared plane capability, PT2-MEDIA-SESSIONS): the route's
/// media declaration, the stream head record core writes on a declared route's rendezvous streams, the
/// flush and pacing words and the transport's describe items gating them, each the next free number of
/// its range (the retired D_UNIT_SUM holds 0x01C8; numbers are never renumbered once landed).
#[test]
fn media_session_words_take_free_numbers() {
    use plane::tag as p;
    assert_eq!(p::D_ROUTE_MEDIA, 0x01C9);
    assert!(is_describe(p::D_ROUTE_MEDIA) && p::LIST.contains(&p::D_ROUTE_MEDIA));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_ROUTE_MEDIA));
    assert_ne!(
        p::D_ROUTE_MEDIA,
        0x01C8,
        "the retired D_UNIT_SUM keeps its number"
    );
    assert_eq!(core::mem::size_of::<plane::RouteMediaRec>(), 16);
    assert_eq!((plane::MS_REMOTE, plane::MS_MIRROR_ONLY), (1, 2));

    assert_eq!(p::STREAM_KIND, 0x017E);
    assert!(is_call(p::STREAM_KIND) && p::LIST.contains(&p::STREAM_KIND));
    assert!(!plane::RETIRED_TAGS.contains(&p::STREAM_KIND));
    assert_eq!(core::mem::size_of::<plane::StreamKindRec>(), 8);
    assert_eq!((plane::SK_MEDIA, plane::SK_CHANNEL), (1, 2));

    assert_eq!((plane::MSG_FLUSH, plane::MSG_PACED), (16, 32));
    let before = plane::MSG_TEXT | plane::MSG_BINARY | plane::MSG_FIN | plane::MSG_ASK;
    assert_eq!(
        before, 0b1111,
        "the four older message bits keep their numbers"
    );
    assert_eq!((plane::MSG_FLUSH | plane::MSG_PACED) & before, 0);

    assert_eq!((transport::E_FLUSH, transport::E_PACED), (512, 1024));
    let pieces = transport::E_TOGETHER
        | transport::E_RESET
        | transport::E_REFUSE
        | transport::E_CLOSE
        | transport::E_CONSUMED
        | transport::E_IDLE
        | transport::E_REFUSE_HEAD_SENT;
    assert_eq!((transport::E_FLUSH | transport::E_PACED) & pieces, 0);
    use transport::tag as t;
    check(
        "transport",
        t::LIST,
        transport::RETIRED_TAGS,
        &[
            ("PATH_TARGET", t::PATH_TARGET, 0x011F),
            ("PATH_PROVEN", t::PATH_PROVEN, 0x0120),
        ],
        &[
            ("D_FLUSH", t::D_FLUSH, 0x0188),
            ("D_PACED", t::D_PACED, 0x0189),
        ],
    );
}

/// D-MEDIA-GENERIC-PATH (G2): core names no connectivity-check protocol. The session's check credentials
/// and the far end's candidate lines are retired (their numbers never reused); a far address is a
/// PATH_TARGET core judges, and a path is proven by the session and accepted by core only on what it heard.
#[test]
fn the_check_protocol_items_are_retired() {
    for gone in [0x0110_u16, 0x0111] {
        assert!(
            transport::RETIRED_TAGS.contains(&gone),
            "{gone:#06x} is retired"
        );
        assert!(!transport::tag::LIST.contains(&gone));
    }
    assert_ne!(transport::tag::PATH_TARGET, transport::tag::PATH_BIND);
    assert_ne!(transport::tag::PATH_PROVEN, transport::tag::PATH_REBIND);
}

/// SECURITY (Z2-16): the plane's client head field allow-list takes the next free describe number.
#[test]
fn head_read_takes_a_free_describe_number() {
    use plane::tag as p;
    assert_eq!(p::D_HEAD_READ, 0x01CA);
    assert!(is_describe(p::D_HEAD_READ) && p::LIST.contains(&p::D_HEAD_READ));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_HEAD_READ));
    assert_ne!(p::D_HEAD_READ, p::D_ROUTE_MEDIA);
    for ok in ["x-a", "a", "x-*", "a1-b2", "a*"] {
        assert!(plane::head_read_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "*",
        "A",
        "x_a",
        "a*b",
        "a**",
        "*a",
        "x y",
        &"a".repeat(129),
    ] {
        assert!(!plane::head_read_ok(bad), "{bad}");
    }
    assert!(plane::head_read_ok(&"a".repeat(128)));
}

/// SECURITY + money (RETRO-ISSUE-GATE G2): a route's declaration that its units issue takes the next free
/// describe number, so core can judge the issuing caller before money and before any dial.
#[test]
fn route_issues_takes_a_free_describe_number() {
    use plane::tag as p;
    assert_eq!(p::D_ROUTE_ISSUES, 0x01CB);
    assert!(is_describe(p::D_ROUTE_ISSUES) && p::LIST.contains(&p::D_ROUTE_ISSUES));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_ROUTE_ISSUES));
    for other in [p::D_HEAD_READ, p::D_ROUTE_MEDIA, p::D_ROUTE_EMPTY_WALK] {
        assert_ne!(p::D_ROUTE_ISSUES, other);
    }
}

/// SECURITY (PT2b F13G, Z2-35 old-key bypass): the keys a plane's `rewrite` applies take the next free
/// describe number, a BASE item (absent = the plane takes no REWRITE: a newly required statement for a
/// plane that takes rewrites, so the plane fingerprint moves); the grammar is one JSON member name of
/// letters, digits, `_` and `-`, a letter first.
#[test]
fn rewrite_key_takes_a_free_describe_number() {
    use plane::tag as p;
    assert_eq!(p::D_REWRITE_KEY, 0x01CF);
    assert!(is_describe(p::D_REWRITE_KEY) && p::LIST.contains(&p::D_REWRITE_KEY));
    assert!(!p::ADDED_LIST.contains(&p::D_REWRITE_KEY));
    assert!(!plane::RETIRED_TAGS.contains(&p::D_REWRITE_KEY));
    for other in [p::D_HEAD_READ, p::D_HELD_PUSH, 0x01CC] {
        assert_ne!(p::D_REWRITE_KEY, other);
    }
    assert_eq!(plane::REWRITE_KEYS_MAX, 16);
    for ok in ["messages", "tools", "system", "a", "toolChoice", "x-y_z9"] {
        assert!(plane::rewrite_key_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "1a",
        "_a",
        "-a",
        "a b",
        "a.b",
        "a*",
        "ä",
        &"a".repeat(65),
    ] {
        assert!(!plane::rewrite_key_ok(bad), "{bad}");
    }
    assert!(plane::rewrite_key_ok(&"a".repeat(64)));
}

/// PT2b F12 (PM ruling): the far end's request id and status facts (F_UPSTREAM_REQUEST_ID 0x208,
/// F_UPSTREAM_STATUS 0x209) are retired: core read neither and no plane stated them. A plane keeps what it
/// learns of the far end under a `D_FACT_KEY` it declares. Both numbers are reserved, never reused.
#[test]
fn the_far_end_request_facts_are_retired_and_never_reused() {
    for retired in [
        ("F_UPSTREAM_REQUEST_ID", 0x208),
        ("F_UPSTREAM_STATUS", 0x209),
    ] {
        assert!(plane::RETIRED_VALUES.contains(&retired), "{retired:?}");
    }
    for live in [plane::F_NAMED_UNIT, plane::F_PROBE_OK] {
        assert!(
            plane::RETIRED_VALUES.iter().all(|(_, v)| *v != live),
            "{live:#x}"
        );
    }
}

/// PT2b F22R: D_UPSTREAM_CARRIER (0x01CC) is retired: nothing in core read it. Its number is reserved for ever,
/// never reused, and an image still stating it is refused (`describe.retired`).
#[test]
fn the_upstream_carrier_item_is_retired_and_never_reused() {
    assert!(plane::RETIRED_VALUES.contains(&("D_UPSTREAM_CARRIER", 0x01CC)));
    assert!(plane::RETIRED_TAGS.contains(&0x01CC));
    assert!(!plane::tag::LIST.contains(&0x01CC));
}

/// H-MCP-AUTHZ (PM ABI ruling: additive): the member-challenge seam is ADDED, never BASE. Auth revision 2
/// adds the login records L_CHALLENGE 0x012C and L_PRIOR_GRANT 0x012D (call records, the next free numbers after
/// L_NONCE 0x012A and the retired 0x012B) and the style flag STYLE_CHALLENGE 16 (the next free D_STYLE_FLAGS bit);
/// plane revision 4 adds the protocol fact F_MEMBER_REFUSAL 0x20E (the next free fact number after
/// F_TRANSLATION_TO 0x20D). None is retired, none is BASE, and none collides with a live item of its kind.
#[test]
fn the_member_challenge_seam_takes_free_added_numbers() {
    use auth::tag as a;
    for (name, tag, frozen) in [
        ("L_CHALLENGE", a::L_CHALLENGE, 0x012C),
        ("L_PRIOR_GRANT", a::L_PRIOR_GRANT, 0x012D),
    ] {
        assert_eq!(tag, frozen, "auth::{name} has its frozen number");
        assert!(is_call(tag), "{name}");
        assert!(a::ADDED_LIST.contains(&tag), "{name} is ADDED");
        assert!(!a::LIST.contains(&tag), "{name} is not BASE");
        assert!(!auth::RETIRED_TAGS.contains(&tag), "{name} is not retired");
    }
    assert_eq!(auth::STYLE_CHALLENGE, 16);
    for other in [
        auth::STYLE_SCOPE,
        auth::STYLE_CALLER,
        auth::STYLE_PER_REQUEST,
        auth::STYLE_FRAME,
    ] {
        assert_eq!(auth::STYLE_CHALLENGE & other, 0, "{other}");
    }
    assert_eq!(auth::STYLE_CHALLENGE_SINCE, 2);
    assert_eq!(plane::F_MEMBER_REFUSAL, 0x20E);
    assert_eq!(plane::F_MEMBER_REFUSAL_SINCE, 4);
    assert_eq!(plane::MEMBER_REFUSAL_MAX, 1024);
    assert_eq!(auth::L_CHALLENGE_MAX, plane::MEMBER_REFUSAL_MAX);
    for live in [
        plane::F_NAMED_UNIT,
        plane::F_PROBE_OK,
        plane::F_TRANSLATION_FROM,
        plane::F_TRANSLATION_TO,
    ] {
        assert_ne!(plane::F_MEMBER_REFUSAL, live);
    }
    assert!(
        plane::RETIRED_VALUES
            .iter()
            .all(|(_, v)| *v != plane::F_MEMBER_REFUSAL)
    );
}

/// Hook revision 2 (packaged guardrails, DESIGN v12 E2): PRIOR_TAIL takes the next free call number after
/// CONTENT; the send/output keys take free numbers after S_GROUP and skip the retired 0x115 (S_STAGE_MODEL) and
/// 0x119 (S_PLANE); STAGE_SEND is the next S_STAGE value; no key names a plane.
#[test]
fn the_guardrail_items_take_free_added_numbers() {
    use hook::tag as h;
    assert_eq!(h::PRIOR_TAIL, 0x0117);
    assert!(is_call(h::PRIOR_TAIL));
    assert!(
        h::ADDED_LIST.contains(&h::PRIOR_TAIL),
        "PRIOR_TAIL is ADDED"
    );
    assert!(!h::LIST.contains(&h::PRIOR_TAIL), "PRIOR_TAIL is not BASE");
    assert!(!hook::RETIRED_TAGS.contains(&h::PRIOR_TAIL));
    let added = [
        ("S_WIRE_FORMAT", hook::S_WIRE_FORMAT, 0x11A),
        ("S_RESEND", hook::S_RESEND, 0x11B),
        ("S_DEADLINE_MS", hook::S_DEADLINE_MS, 0x11C),
        ("S_FINAL", hook::S_FINAL, 0x11D),
        ("S_GRANT", hook::S_GRANT, 0x11E),
        ("S_RELEASE_LEN", hook::S_RELEASE_LEN, 0x11F),
        ("S_PATH", hook::S_PATH, 0x120),
        ("S_METHOD", hook::S_METHOD, 0x121),
        ("S_MESSAGE_KIND", hook::S_MESSAGE_KIND, 0x122),
        ("S_HEAD_PATH", hook::S_HEAD_PATH, 0x123),
    ];
    let base = [
        hook::S_BUDGET_REMAINING_MICROS,
        hook::S_USER_SUBJECT,
        hook::S_ATTEMPT,
        hook::S_PREVIOUS_FAILURE,
        hook::S_OUTCOME,
        hook::S_STATUS,
        hook::S_ROUTING_POLICY,
        hook::S_SET,
        hook::S_INGRESS_PROTOCOL,
        hook::S_KEY_ID,
        hook::S_KEY_NAME,
        hook::S_REMAINING_CANDIDATES,
        hook::S_STAGE,
        hook::S_CONTENT_TYPE,
        hook::S_STAGE_MEMBER,
        hook::S_GROUP,
    ];
    for (i, (name, key, frozen)) in added.iter().enumerate() {
        assert_eq!(key, frozen, "hook::{name} has its frozen number");
        assert!(!base.contains(key), "{name} is a new key");
        assert!(
            hook::RETIRED_VALUES.iter().all(|(_, v)| v != key),
            "{name} reuses no retired key"
        );
        assert!(
            added[..i].iter().all(|(_, k, _)| k != key),
            "{name} is unique"
        );
    }
    assert_eq!((hook::STAGE_SEND, hook::STAGE_SEND_SINCE), (5, 2));
    for stage in [
        hook::STAGE_CANDIDATE,
        hook::STAGE_ROUTING,
        hook::STAGE_RESPONSE,
        hook::STAGE_OUTPUT,
    ] {
        assert_ne!(hook::STAGE_SEND, stage);
    }
    assert_ne!(hook::GRANT_RO, hook::GRANT_RW);
    assert_ne!(hook::MESSAGE_TEXT, hook::MESSAGE_BINARY);
    // 0 is never a stated value.
    assert_ne!(hook::GRANT_RO, 0);
    assert_ne!(hook::MESSAGE_TEXT, 0);
}
