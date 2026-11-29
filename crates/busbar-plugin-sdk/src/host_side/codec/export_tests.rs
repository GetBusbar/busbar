// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The export codec's tests: the `deliver` and `confirm` answers, the open ceiling, and the `render` snapshot.

use crate::kinds::export::export::{CUSTODY_DURABLE, CUSTODY_NONE, SampleRec};
use crate::records::Reply;

use super::*;

fn ack(w: &mut Reply, accepted: u64) {
    w.put_pod(tag::ACK, &Ack { accepted }).unwrap();
}
fn cust(w: &mut Reply, level: u32, recheck_s: u32) {
    w.put_pod(tag::CUSTODY, &CustodyRec { level, recheck_s })
        .unwrap();
}
fn run(w: &Reply, confirm: bool) -> Result<Delivered<'_>, RecErr> {
    delivered(Records::new(w.as_bytes()), confirm)
}

#[test]
fn confirm_accepts_none_and_each_positive_custody_level() {
    for level in CUSTODY_NONE..=CUSTODY_INDEXED {
        let mut w = Reply::new();
        cust(&mut w, level, 7);
        let found = confirmed(Records::new(w.as_bytes())).unwrap();
        assert_eq!((found.level, found.recheck_s), (level, 7));
    }
}

#[test]
fn confirm_refuses_missing_duplicate_or_out_of_range_custody() {
    assert!(confirmed(Records::new(&[])).is_err());
    let mut w = Reply::new();
    cust(&mut w, CUSTODY_INDEXED + 1, 0);
    assert!(confirmed(Records::new(w.as_bytes())).is_err());
    let mut w = Reply::new();
    cust(&mut w, CUSTODY_ACCEPTED, 0);
    cust(&mut w, CUSTODY_INDEXED, 0);
    assert!(confirmed(Records::new(w.as_bytes())).is_err());
}

#[test]
fn confirm_does_not_accept_a_delivery_ack_or_body() {
    let mut w = Reply::new();
    ack(&mut w, 1);
    cust(&mut w, CUSTODY_INDEXED, 0);
    assert!(confirmed(Records::new(w.as_bytes())).is_err());
    let mut w = Reply::new();
    cust(&mut w, CUSTODY_INDEXED, 0);
    w.put(tag::BODY, b"must not be returned on confirm")
        .unwrap();
    assert!(confirmed(Records::new(w.as_bytes())).is_err());
}

#[test]
fn an_ack_alone_and_with_custody() {
    let mut w = Reply::new();
    ack(&mut w, 5);
    let (accepted, append, found) = run(&w, false).unwrap();
    assert_eq!((accepted, append), (5, None));
    assert!(found.is_none());
    cust(&mut w, CUSTODY_DURABLE, 0);
    let (accepted, append, found) = run(&w, false).unwrap();
    assert_eq!((accepted, append), (5, None));
    let found = found.unwrap();
    assert_eq!((found.level, found.recheck_s), (CUSTODY_DURABLE, 0));
}

#[test]
fn append_then_ack_carries_the_tail() {
    let mut w = Reply::new();
    w.put_pod_tail(tag::APPEND, &AppendRec { dest: 2, _r: 0 }, b"x\n")
        .unwrap();
    ack(&mut w, 1);
    let (accepted, append, found) = run(&w, false).unwrap();
    assert_eq!((accepted, append), (1, Some((2, &b"x\n"[..]))));
    assert!(found.is_none());
}

#[test]
fn custody_grammar_faults() {
    // After APPEND.
    let mut w = Reply::new();
    w.put_pod_tail(tag::APPEND, &AppendRec { dest: 1, _r: 0 }, b"")
        .unwrap();
    ack(&mut w, 1);
    cust(&mut w, 1, 0);
    assert!(run(&w, true).is_err());
    // NONE, and a level above INDEXED.
    for level in [CUSTODY_NONE, 4] {
        let mut w = Reply::new();
        ack(&mut w, 1);
        cust(&mut w, level, 0);
        assert!(run(&w, true).is_err());
    }
    // Twice.
    let mut w = Reply::new();
    ack(&mut w, 1);
    cust(&mut w, 1, 0);
    cust(&mut w, 1, 0);
    assert!(run(&w, true).is_err());
    // recheck_s without M_CONFIRM, and with it.
    let mut w = Reply::new();
    ack(&mut w, 1);
    cust(&mut w, 1, 30);
    assert!(run(&w, false).is_err());
    assert_eq!(run(&w, true).unwrap().2.unwrap().recheck_s, 30);
    // Before ACK, and no ACK at all.
    let mut w = Reply::new();
    cust(&mut w, 1, 0);
    ack(&mut w, 1);
    assert!(run(&w, true).is_err());
    let mut w = Reply::new();
    cust(&mut w, 1, 0);
    assert!(run(&w, true).is_err());
}

#[test]
fn the_ceiling_is_one_last_custody() {
    let open = |build: &dyn Fn(&mut Reply)| {
        let mut w = Reply::new();
        w.put_pod(generic::INSTANCE, &crate::records::InstanceRec { inst: 1 })
            .unwrap();
        build(&mut w);
        ceiling(Records::new(w.as_bytes()))
    };
    assert_eq!(open(&|_| {}).unwrap(), None);
    assert_eq!(open(&|w| cust(w, 2, 0)).unwrap(), Some(2));
    assert!(open(&|w| cust(w, 0, 0)).is_err());
    assert!(open(&|w| cust(w, 4, 0)).is_err());
    assert!(open(&|w| cust(w, 1, 5)).is_err());
    assert!(
        open(&|w| {
            cust(w, 1, 0);
            cust(w, 1, 0);
        })
        .is_err()
    );
    assert!(
        open(&|w| {
            cust(w, 1, 0);
            w.put_text(generic::TEXT, "late").unwrap();
        })
        .is_err()
    );
}

#[test]
fn a_batch_is_one_text_record_per_line() {
    let mut w = Reply::new();
    encode_batch(&mut w, &[b"{\"a\":1}", b"", b"{\"b\":2}"]).unwrap();
    let bodies = Records::new(w.as_bytes())
        .map(|r| {
            let r = r.unwrap();
            assert_eq!(r.tag, generic::TEXT);
            r.body.to_vec()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        bodies,
        [b"{\"a\":1}".to_vec(), Vec::new(), b"{\"b\":2}".to_vec()]
    );
}

#[test]
fn a_snapshot_round_trips_its_families() {
    let samples = [
        SampleIn {
            value: 3.0,
            bound: 0.5,
            ts_ms: 7,
            role: SAMPLE_BUCKET,
            labels: &[("le", "0.5"), ("route", "a")],
        },
        SampleIn {
            value: 4.0,
            bound: 9.0,
            ts_ms: 8,
            role: 0,
            labels: &[],
        },
    ];
    let families = [FamilyIn {
        kind: 3,
        name: "latency",
        help: "how long",
        samples: &samples,
    }];
    let mut w = Reply::new();
    encode_snapshot(&mut w, &families).unwrap();
    let mut top = Records::new(w.as_bytes());
    let family = top.next().unwrap().unwrap();
    assert!(top.next().is_none());
    assert_eq!(family.tag, tag::M_FAMILY);
    let (head, tail) = family.pod_tail::<FamilyRec>().unwrap();
    assert_eq!((head.kind, head._r), (3, 0));
    let mut nested = Records::new(tail);
    assert_eq!(nested.next().unwrap().unwrap().text().unwrap(), "latency");
    assert_eq!(nested.next().unwrap().unwrap().text().unwrap(), "how long");
    let first = nested.next().unwrap().unwrap();
    let (rec, labels) = first.pod_tail::<SampleRec>().unwrap();
    assert_eq!(
        (rec.value, rec.bound, rec.ts_ms, rec.role),
        (3.0, 0.5, 7, SAMPLE_BUCKET)
    );
    let pairs = Records::new(labels)
        .map(|l| {
            let (k, v) = l.unwrap().pair().unwrap();
            (k.to_string(), v.to_vec())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        pairs,
        [
            ("le".to_string(), b"0.5".to_vec()),
            ("route".to_string(), b"a".to_vec())
        ]
    );
    let second = nested.next().unwrap().unwrap();
    let (rec, labels) = second.pod_tail::<SampleRec>().unwrap();
    assert!(rec.bound.is_nan());
    assert!(labels.is_empty());
    assert!(nested.next().is_none());
}
#[test]
fn a_snapshot_rolls_back_a_family_when_nested_output_is_full() {
    use crate::records::Fixed;
    let samples = [SampleIn {
        value: 3.0,
        bound: 0.5,
        ts_ms: 7,
        role: SAMPLE_BUCKET,
        labels: &[("le", "0.5")],
    }];
    let families = [FamilyIn {
        kind: 3,
        name: "latency",
        help: "how long",
        samples: &samples,
    }];
    let mut bytes = [0u8; 64];
    let mut fixed = Fixed::new(&mut bytes);
    fixed.put_text(generic::TEXT, "kept").unwrap();
    let before = fixed.as_bytes().to_vec();
    assert!(encode_snapshot(&mut fixed, &families).is_err());
    assert_eq!(fixed.as_bytes(), before);
    let used = fixed.len();
    assert!(bytes[used..].iter().all(|byte| *byte == 0));
}

#[test]
fn an_empty_snapshot_family_preserves_its_wire_bytes() {
    let families = [FamilyIn {
        kind: 3,
        name: "n",
        help: "h",
        samples: &[],
    }];
    let mut expected_tail = Reply::new();
    expected_tail.put_text(tag::M_NAME, "n").unwrap();
    expected_tail.put_text(tag::M_HELP, "h").unwrap();
    let mut expected = Reply::new();
    expected
        .put_pod_tail(
            tag::M_FAMILY,
            &FamilyRec { kind: 3, _r: 0 },
            expected_tail.as_bytes(),
        )
        .unwrap();
    let mut actual = Reply::new();
    encode_snapshot(&mut actual, &families).unwrap();
    assert_eq!(actual.as_bytes(), expected.as_bytes());
}
