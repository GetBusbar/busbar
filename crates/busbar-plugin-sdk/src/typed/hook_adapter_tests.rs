// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Side tests of the opinion sink: a verb that does not fit whole leaves nothing.

use super::*;

/// The most bytes a Reply takes.
const REPLY_CAP: usize = 16 << 20;

/// A reply with room for a VERDICT and a few bytes more.
fn nearly_full() -> (Reply, usize) {
    let mut reply = Reply::new();
    let fill = vec![0; REPLY_CAP - 40];
    reply.put(tag::TEXT, &fill).expect("fits");
    let len = reply.as_bytes().len();
    (reply, len)
}

#[test]
fn a_verb_whose_payload_does_not_fit_is_not_stated() {
    type Verb = fn(&mut Verdicts<Reply>) -> Result<(), Full>;
    let verbs: [(&str, Verb); 5] = [
        ("rewrite", |v| v.rewrite(&[b'x'; 64])),
        ("reject", |v| v.reject(Some(403), &"m".repeat(64))),
        ("prefer", |v| v.prefer(0..64)),
        ("prioritize", |v| v.prioritize(0..64)),
        ("restrict", |v| v.restrict(["a", "b", "c", "d", "e"])),
    ];
    for (name, verb) in verbs {
        let (w, before) = nearly_full();
        let mut opinion = Verdicts { w };
        assert!(verb(&mut opinion).is_err(), "{name}");
        assert_eq!(opinion.w.as_bytes().len(), before, "{name} left a VERDICT");
        opinion.abstain().expect("and room for another opinion");
    }
}
