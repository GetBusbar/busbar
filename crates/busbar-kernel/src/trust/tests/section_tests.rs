// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::plane::{PinMechanismDecl, TrustKeyDecl, TrustRole};

use super::{judge_entry, parse_entry, parse_section, DeclaredPin};
use crate::trust::reverify::Policy;

const MECHANISMS: &[PinMechanismDecl] = &[
    PinMechanismDecl {
        token: "sealed_key",
        root: true,
        peer_key: false,
    },
    PinMechanismDecl {
        token: "open",
        root: false,
        peer_key: false,
    },
];

const KEYS: &[TrustKeyDecl] = &[
    TrustKeyDecl {
        key: "anchor",
        role: TrustRole::Pin,
        fingerprint: true,
        default: None,
        mechanisms: MECHANISMS,
    },
    TrustKeyDecl {
        key: "recheck_after",
        role: TrustRole::ReverifyTtl,
        fingerprint: false,
        default: Some("5s"),
        mechanisms: &[],
    },
    TrustKeyDecl {
        key: "calm_down",
        role: TrustRole::RecoveryBackoff,
        fingerprint: false,
        default: Some("15m"),
        mechanisms: &[],
    },
];

fn entry(yaml: &str) -> busbar_contract::yaml::Value {
    busbar_contract::yaml::from_str(yaml).expect("test yaml parses")
}

fn refusal(yaml: &str) -> String {
    parse_entry("`bays.dock`", &entry(yaml), KEYS).expect_err("the kernel must refuse this entry")
}

#[test]
fn a_rooted_mechanism_with_no_key_is_refused_by_the_kernel() {
    for yaml in [
        "anchor: { mechanism: sealed_key }",
        "anchor: { mechanism: sealed_key, key: \"   \" }",
    ] {
        assert_eq!(
            refusal(yaml),
            "`bays.dock`: `anchor.mechanism: sealed_key` needs `anchor.key:` — the out-of-band \
             material this registration is verified against. A pin with nothing to verify with is \
             not a pin."
        );
    }
}

#[test]
fn the_no_root_mechanism_carrying_a_key_is_refused_by_the_kernel() {
    assert_eq!(
        refusal("anchor: { mechanism: open, key: k }"),
        "`bays.dock`: `anchor.mechanism: open` must not carry `anchor.key:`. `open` means there is \
         no authenticity root; key material that is never verified against reads to an operator \
         as protection that does not exist. Name the real mechanism, or drop the key."
    );
}

#[test]
fn a_bad_cadence_is_refused_by_the_kernel() {
    assert_eq!(
        refusal("recheck_after: \"5\""),
        "`bays.dock`: `recheck_after:` duration needs a unit (s|m|h|d), e.g. 7d"
    );
    assert_eq!(
        refusal("recheck_after: soon"),
        "`bays.dock`: `recheck_after:` invalid duration 'soon': expected <number><s|m|h|d>"
    );
    assert_eq!(
        refusal("calm_down: 5x"),
        "`bays.dock`: `calm_down:` invalid duration unit 'x': use s|m|h|d"
    );
}

#[test]
fn a_pin_the_declaration_does_not_describe_is_refused() {
    assert_eq!(
        refusal("anchor: { mechanism: nope, key: k }"),
        "`bays.dock`: `anchor.mechanism: nope` is not one of `sealed_key`, `open`"
    );
    assert_eq!(
        refusal("anchor: { key: k }"),
        "`bays.dock`: `anchor.mechanism:` is required: name the authenticity root this \
         registration has"
    );
    assert_eq!(
        refusal("anchor: sealed_key"),
        "`bays.dock`: `anchor:` must be a pin object naming its `mechanism:`"
    );
    assert_eq!(
        refusal("anchor: { mechanism: open, colour: red }"),
        "`bays.dock`: `anchor.colour:` is not a field of `anchor:`"
    );
}

#[test]
fn a_fingerprint_is_a_pin_field_only_where_the_declaration_allows_one() {
    let no_fingerprint: Vec<TrustKeyDecl> = KEYS
        .iter()
        .map(|k| TrustKeyDecl {
            fingerprint: false,
            ..*k
        })
        .collect();
    let e = entry("anchor: { mechanism: sealed_key, key: k, fingerprint: f }");
    assert_eq!(
        parse_entry("`bays.dock`", &e, &no_fingerprint).unwrap_err(),
        "`bays.dock`: `anchor.fingerprint:` is not a field of `anchor:`"
    );
    let parsed = parse_entry("`bays.dock`", &e, KEYS).expect("allowed here");
    assert_eq!(parsed.pin.and_then(|p| p.fingerprint).as_deref(), Some("f"));
}

#[test]
fn a_good_entry_yields_its_pin_and_cadence() {
    let parsed = parse_entry(
        "`bays.dock`",
        &entry("anchor: { mechanism: sealed_key, key: K }\nrecheck_after: 0s\ncalm_down: 2m"),
        KEYS,
    )
    .expect("a well-formed entry parses");
    assert_eq!(
        parsed.pin,
        Some(DeclaredPin {
            mechanism: "sealed_key".into(),
            root: true,
            peer_key: false,
            key: Some("K".into()),
            fingerprint: None,
        })
    );
    assert_eq!(
        parsed.policy,
        Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 120_000,
        }
    );
}

#[test]
fn an_absent_or_null_key_takes_the_declared_default() {
    for yaml in ["url: x", "recheck_after: ~\ncalm_down: ~"] {
        let parsed = parse_entry("`bays.dock`", &entry(yaml), KEYS).expect("defaults apply");
        assert_eq!(parsed.pin, None);
        assert_eq!(
            parsed.policy,
            Policy {
                ttl_ms: 5_000,
                recovery_backoff_ms: 900_000,
            }
        );
    }

    let parsed = parse_entry("`bays.dock`", &entry("url: x"), &[]).expect("no keys, no rules");
    assert_eq!(
        parsed.policy,
        Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        }
    );
}

#[test]
fn a_section_is_read_per_registration_skipping_the_reserved_words() {
    let section = entry(
        "hooks: [h]\nupstream_credentials: own\n\
         a:\n  anchor: { mechanism: open }\n\
         b:\n  anchor: { mechanism: sealed_key, key: K }\n  recheck_after: 1m\n",
    );
    let book = parse_section("bays", &section, KEYS).expect("the section parses");
    assert_eq!(book.keys().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(book["b"].policy.ttl_ms, 60_000);

    let bad = entry("a:\n  anchor: { mechanism: open }\nb:\n  recheck_after: never\n");
    assert_eq!(
        parse_section("bays", &bad, KEYS).unwrap_err(),
        "`bays.b`: `recheck_after:` invalid duration 'never': expected <number><s|m|h|d>"
    );
}

#[test]
fn the_pre_parse_judgement_leaves_a_malformed_shape_to_the_plane() {
    for yaml in [
        "anchor: sealed_key",
        "anchor: { mechanism: nope }",
        "anchor: { key: k }",
        "anchor: { mechanism: open, colour: red }",
        "anchor: { mechanism: [x] }",
        "recheck_after: 5",
    ] {
        judge_entry("`bays.dock`", &entry(yaml), KEYS)
            .unwrap_or_else(|e| panic!("`{yaml}` is the plane's to refuse, got: {e}"));
    }
    assert_eq!(
        judge_entry(
            "`bays.dock`",
            &entry("anchor: { mechanism: sealed_key }"),
            KEYS
        )
        .unwrap_err(),
        refusal("anchor: { mechanism: sealed_key }")
    );
    assert_eq!(
        judge_entry("`bays.dock`", &entry("calm_down: 5x"), KEYS).unwrap_err(),
        "`bays.dock`: `calm_down:` invalid duration unit 'x': use s|m|h|d"
    );
}

/// #302 (owner 2026-11-16T23:15Z, config KEEP list item 2; UPSTREAMS-DECLARED r3 §2.4): a
/// registration's `allow_private` is core's own boolean at its declared registration, read and
/// judged by the upstream split (`upstreams::entry`). The trust reader neither refuses it by name
/// nor reads it: the key is not a trust fact.
#[test]
fn allow_private_on_a_registration_is_not_a_trust_refusal() {
    for written in [
        "allow_private: true",
        "allow_private: false",
        "allow_private: null",
        "{ url: 'https://a.test', allow_private: true }",
    ] {
        for at in ["`tools.probe`", "`agents.probe`"] {
            assert!(parse_entry(at, &entry(written), KEYS).is_ok(), "{written}");
            assert!(judge_entry(at, &entry(written), KEYS).is_ok(), "{written}");
            assert!(parse_entry(at, &entry(written), &[]).is_ok(), "{written}");
        }
    }
}

#[test]
fn configured_item_approvals_are_read_under_the_declared_field() {
    const APPROVALS: &[TrustKeyDecl] = &[TrustKeyDecl {
        key: "permitted",
        role: TrustRole::ItemApprovals,
        fingerprint: false,
        default: Some("digest"),
        mechanisms: &[],
    }];
    let parsed = parse_entry(
        "`bays.dock`",
        &entry(
            "permitted: { a: { digest: ' d1 ' }, b: { digest: '  ' }, c: {}, d: { other: x }, e: 7 }",
        ),
        APPROVALS,
    )
    .expect("parses");
    assert_eq!(
        parsed.approved.into_iter().collect::<Vec<_>>(),
        vec![("a".to_string(), "d1".to_string())]
    );
    let none = parse_entry("`bays.dock`", &entry("permitted: [a, b]"), APPROVALS).expect("parses");
    assert!(none.approved.is_empty());
}

#[test]
fn a_rootless_registration_seeds_no_configured_approval() {
    const ROOTED_APPROVALS: &[TrustKeyDecl] = &[
        TrustKeyDecl {
            key: "anchor",
            role: TrustRole::Pin,
            fingerprint: false,
            default: None,
            mechanisms: MECHANISMS,
        },
        TrustKeyDecl {
            key: "permitted",
            role: TrustRole::ItemApprovals,
            fingerprint: false,
            default: Some("digest"),
            mechanisms: &[],
        },
    ];
    let open = parse_entry(
        "`bays.dock`",
        &entry("anchor: { mechanism: open }\npermitted: { a: { digest: d1 } }"),
        ROOTED_APPROVALS,
    )
    .expect("parses");
    assert!(open.rootless());
    assert!(open.approved.is_empty(), "no root, no approval");
    let sealed = parse_entry(
        "`bays.dock`",
        &entry("anchor: { mechanism: sealed_key, key: k }\npermitted: { a: { digest: d1 } }"),
        ROOTED_APPROVALS,
    )
    .expect("parses");
    assert_eq!(sealed.approved.len(), 1);
}

/// DES-QE-PLANE-ROOT r2 (review A F2): the legacy trust section does NOT judge a `root` pin's key as an Ed25519 key at
/// load. `root` means "needs key material", never its form: a `local_program` pin is `root && !peer_key` and its key is
/// a command path. The plane-root key check lives in `plane_book::approval_entry` (TRUST_APPROVAL) only.
#[test]
fn legacy_root_pin_key_text_is_not_judged_at_load() {
    const LOCAL: &[PinMechanismDecl] = &[PinMechanismDecl {
        token: "local_program",
        root: true,
        peer_key: false,
    }];
    let keys: Vec<TrustKeyDecl> = KEYS
        .iter()
        .map(|k| TrustKeyDecl {
            mechanisms: if matches!(k.role, TrustRole::Pin) {
                LOCAL
            } else {
                k.mechanisms
            },
            ..*k
        })
        .collect();
    let e = entry("anchor: { mechanism: local_program, key: /usr/local/bin/tool-server }");
    let parsed =
        parse_entry("`bays.dock`", &e, &keys).expect("a command path is a legacy root key");
    assert_eq!(
        parsed.pin.and_then(|p| p.key).as_deref(),
        Some("/usr/local/bin/tool-server")
    );
    assert_eq!(judge_entry("`bays.dock`", &e, &keys), Ok(()));
}
