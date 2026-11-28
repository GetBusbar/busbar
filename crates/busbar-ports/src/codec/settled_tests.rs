// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W1-A5: `decode_settled`'s grammar: INSTANCE, then an optional CONFIG and CORE_CFG*, stopping before a last
//! export CUSTODY.

use busbar_plugin_sdk::kinds::export::export::tag::CUSTODY;
use busbar_plugin_sdk::kinds::export::export::{CustodyRec, CUSTODY_ACCEPTED};
use busbar_plugin_sdk::records::{
    core_cfg, tag, CoreCfgRec, InstanceRec, RecErr, Records, Reply, Writer,
};

use super::*;

fn open() -> Reply {
    let mut w = Reply::new();
    w.put_pod(tag::INSTANCE, &InstanceRec { inst: 7 }).unwrap();
    w
}

fn cfg(w: &mut Reply, section: u32, name: &str, value: &[u8]) {
    let head = CoreCfgRec {
        section,
        name_len: name.len() as u32,
    };
    w.put_pod_tail(tag::CORE_CFG, &head, &[name.as_bytes(), value].concat())
        .unwrap();
}

fn settled(w: &Reply) -> Result<Option<SettledOut<'_>>, RecErr> {
    settled_records(Records::new(w.as_bytes()), None)
}

#[test]
fn an_open_answer_with_only_an_instance_has_no_settled_part() {
    assert!(settled(&open()).unwrap().is_none());
}

#[test]
fn converting_open_without_config_is_unchanged_and_canonical_open_refuses_core_fragments() {
    const CONVERT_UNSTAMPED: bool = true;
    const CANONICAL: bool = false;
    let empty = open();
    // #432: a converting open that answers no CONFIG leaves the bag unchanged; core settles it as bound.
    assert!(for_purpose(
        Records::new(empty.as_bytes()),
        CONVERT_UNSTAMPED,
        KindCode::Store
    )
    .unwrap()
    .is_none());
    assert!(
        for_purpose(Records::new(empty.as_bytes()), CANONICAL, KindCode::Store)
            .unwrap()
            .is_none()
    );
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    assert!(for_purpose(
        Records::new(w.as_bytes()),
        CONVERT_UNSTAMPED,
        KindCode::Store
    )
    .unwrap()
    .is_some());
    cfg(&mut w, core_cfg::LIFT, "", br#""/token""#);
    assert!(for_purpose(Records::new(w.as_bytes()), CANONICAL, KindCode::Store).is_err());
    assert!(for_purpose(
        Records::new(w.as_bytes()),
        CONVERT_UNSTAMPED,
        KindCode::Store
    )
    .unwrap()
    .is_some());
}

/// A canonical open converting an older section of a stamped document may hand back the operator's root as
/// TRUST_APPROVAL (core files it only beside that conversion); any other section beside it still refuses.
#[test]
fn canonical_open_admits_only_trust_approval_core_fragments() {
    const CANONICAL: bool = false;
    let mut w = open();
    w.put(tag::CONFIG, br#"{"format":2}"#).unwrap();
    cfg(
        &mut w,
        core_cfg::TRUST_APPROVAL,
        "billing",
        br#"{"root":{"mechanism":"jws_issuer_key","key":"k"}}"#,
    );
    let got = for_purpose(Records::new(w.as_bytes()), CANONICAL, KindCode::Store)
        .unwrap()
        .expect("the conversion's CONFIG");
    assert_eq!(got.core_cfg.count(), 1);
    cfg(&mut w, core_cfg::LIMITS, "", b"{}");
    assert!(for_purpose(Records::new(w.as_bytes()), CANONICAL, KindCode::Store).is_err());
}

#[test]
fn config_alone_and_config_with_core_cfg_are_borrowed_from_the_answer() {
    let mut w = open();
    w.put(tag::CONFIG, br#"{"a":1}"#).unwrap();
    let got = settled(&w).unwrap().unwrap();
    assert_eq!(got.config, br#"{"a":1}"#);
    assert_eq!(got.core_cfg.count(), 0);

    cfg(
        &mut w,
        core_cfg::UPSTREAM,
        "primary",
        br#"{"url":"https://x"}"#,
    );
    cfg(&mut w, core_cfg::LIMITS, "", b"{}");
    let got = settled(&w).unwrap().unwrap();
    let recs: Vec<_> = got.core_cfg.map(Result::unwrap).collect();
    assert_eq!(recs.len(), 2);
    let (head, tail) = recs[0].pod_tail::<CoreCfgRec>().unwrap();
    assert_eq!(head.section, core_cfg::UPSTREAM);
    assert_eq!(&tail[..head.name_len as usize], b"primary");
    let (head, tail) = recs[1].pod_tail::<CoreCfgRec>().unwrap();
    assert_eq!(
        (head.section, head.name_len, tail),
        (core_cfg::LIMITS, 0, &b"{}"[..])
    );
}

#[test]
fn a_last_custody_record_ends_the_settled_part_and_is_not_in_it() {
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    cfg(&mut w, core_cfg::LIFT, "", br#""/token""#);
    w.put(CUSTODY, &[0; 8]).unwrap();
    let got = settled(&w).unwrap().unwrap();
    assert_eq!(got.core_cfg.count(), 1);

    // An instance with no settled part may still end in CUSTODY.
    let mut w = open();
    w.put(CUSTODY, &[0; 8]).unwrap();
    assert!(settled(&w).unwrap().is_none());

    // A second CUSTODY is a start fact too, so the generic grammar stops at the first; the export decoder refuses
    // the second (the ceiling is the answer's last record).
    let custody = CustodyRec {
        level: CUSTODY_ACCEPTED,
        recheck_s: 0,
    };
    let mut w = open();
    w.put_pod(CUSTODY, &custody).unwrap();
    w.put_pod(CUSTODY, &custody).unwrap();
    assert!(settled(&w).unwrap().is_none());
    let answer = busbar_plugin_sdk::host_side::answer::Answer::parse(
        busbar_plugin_sdk::types::Status::OK,
        w.as_bytes(),
    )
    .unwrap();
    assert_eq!(
        crate::codec::export::decode_ceiling(&answer),
        Err(RecErr::Size)
    );
    // Only start facts may follow the first one: a CORE_CFG after CUSTODY is a kind-range record there.
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    w.put_pod(CUSTODY, &custody).unwrap();
    cfg(&mut w, core_cfg::LIMITS, "", b"{}");
    assert_eq!(settled(&w).err(), Some(RecErr::Unknown(tag::CORE_CFG)));
}

#[test]
fn any_other_record_after_instance_is_an_unknown_tag() {
    let mut w = open();
    w.put(0x0101, b"").unwrap();
    assert_eq!(settled(&w).err(), Some(RecErr::Unknown(0x0101)));
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    w.put(tag::TEXT, b"x").unwrap();
    assert_eq!(settled(&w).err(), Some(RecErr::Unknown(tag::TEXT)));
}

#[test]
fn core_cfg_needs_config_and_config_comes_once_first() {
    let mut w = open();
    cfg(&mut w, core_cfg::LIMITS, "", b"{}");
    assert!(settled(&w).is_err());
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    w.put(tag::CONFIG, b"{}").unwrap();
    assert!(settled(&w).is_err());
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    cfg(&mut w, core_cfg::LIMITS, "", b"{}");
    w.put(tag::CONFIG, b"{}").unwrap();
    assert!(settled(&w).is_err());
}

#[test]
fn an_answer_without_a_leading_instance_is_refused() {
    let mut w = Reply::new();
    w.put(tag::CONFIG, b"{}").unwrap();
    assert!(settled(&w).is_err());
    assert!(settled_records(Records::new(&[]), Some(KindCode::Store)).is_err());
}

#[test]
fn config_and_core_cfg_values_are_utf8_and_names_follow_the_grammar() {
    let mut w = open();
    w.put(tag::CONFIG, &[0xff, 0xfe]).unwrap();
    assert_eq!(settled(&w).err(), Some(RecErr::Utf8));

    let bad = |section: u32, name: &str, value: &[u8]| {
        let mut w = open();
        w.put(tag::CONFIG, b"{}").unwrap();
        cfg(&mut w, section, name, value);
        settled(&w).is_err()
    };
    assert!(bad(core_cfg::UPSTREAM, "Upper", b"{}"));
    assert!(bad(core_cfg::UPSTREAM, "", b"{}"));
    assert!(bad(core_cfg::UPSTREAM, &"a".repeat(65), b"{}"));
    assert!(bad(core_cfg::UPSTREAM, "has space", b"{}"));
    assert!(bad(core_cfg::UPSTREAM, "ok", &[0xff]));
    assert!(!bad(core_cfg::UPSTREAM, "a.b_c-1", b"{}"));
    assert!(!bad(core_cfg::TRUST_APPROVAL, &"a".repeat(64), b"{}"));
    // LIMITS and LIFT are always the migrating instance's own: the name is empty.
    assert!(!bad(core_cfg::LIMITS, "", b"{}"));
    assert!(bad(core_cfg::LIMITS, "x", b"{}"));
    assert!(bad(core_cfg::LIFT, "x", b"\"/p\""));

    // A name longer than the record is a size error.
    let mut w = open();
    w.put(tag::CONFIG, b"{}").unwrap();
    let head = CoreCfgRec {
        section: core_cfg::UPSTREAM,
        name_len: 9,
    };
    w.put_pod_tail(tag::CORE_CFG, &head, b"abc").unwrap();
    assert_eq!(settled(&w).err(), Some(RecErr::Size));
}

#[test]
fn a_settled_limits_value_is_applied_in_memory_clamped_and_never_over_a_set_number() {
    let base = InstanceLimits {
        max_inflight: 4,
        ..InstanceLimits::default()
    };
    let got = with_limits_json(
        base,
        br#"{"timeout_ms": 700000, "connect_timeout_ms": 1500, "max_inflight": 9, "plaintext": "deny"}"#,
    );
    assert_eq!(
        (got.timeout_ms, got.connect_timeout_ms, got.max_inflight),
        (MAX_LIMIT_MS, 1_500, 4),
        "clamped to 600,000 ms; a number the instance already carries is kept"
    );
    let big = with_limits_json(InstanceLimits::default(), br#"{"max_inflight": 70000}"#);
    assert_eq!(big.max_inflight, MAX_INFLIGHT);
    assert_eq!(
        with_limits_json(InstanceLimits::default(), b"[1]"),
        InstanceLimits::default(),
        "not an object: unchanged"
    );
}

#[test]
fn only_export_open_admits_a_trailing_custody_record() {
    let mut reply = open();
    reply
        .put_pod(
            CUSTODY,
            &CustodyRec {
                level: CUSTODY_ACCEPTED,
                recheck_s: 0,
            },
        )
        .unwrap();
    assert!(
        for_purpose(Records::new(reply.as_bytes()), false, KindCode::Export)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        for_purpose(Records::new(reply.as_bytes()), false, KindCode::Store).err(),
        Some(RecErr::Unknown(CUSTODY))
    );
}

/// INTERFACE-MOVE row 26: an auth open may end its answer with its AUTHORIZATION_ENDPOINT statement, after any
/// CONFIG; the settled part stops before it (the auth decoder judges it). No other kind's open may: there the
/// same number is another kind's record, and out of place.
#[test]
fn only_an_auth_open_admits_a_trailing_authorization_statement() {
    use busbar_plugin_sdk::auth::tag::AUTHORIZATION_ENDPOINT;
    const BAG: &[u8] = br#"{"issuer":"https://idp.example.com"}"#;
    let mut reply = open();
    reply.put(tag::CONFIG, BAG).unwrap();
    reply
        .put_text(AUTHORIZATION_ENDPOINT, "https://idp.example.com/authorize")
        .unwrap();
    let got = for_purpose(Records::new(reply.as_bytes()), false, KindCode::Auth)
        .expect("an auth open may state its authorization endpoint last")
        .expect("the CONFIG before it is the settled bag");
    assert_eq!(got.config, BAG);
    for kind in [
        KindCode::Store,
        KindCode::Secret,
        KindCode::Hook,
        KindCode::Export,
        KindCode::Plane,
        KindCode::Transport,
    ] {
        assert_eq!(
            for_purpose(Records::new(reply.as_bytes()), false, kind).err(),
            Some(RecErr::Unknown(AUTHORIZATION_ENDPOINT)),
            "{kind:?}"
        );
    }
    // Kind-blind (limits only) reads up to it as well.
    assert!(settled(&reply).is_ok());
}
