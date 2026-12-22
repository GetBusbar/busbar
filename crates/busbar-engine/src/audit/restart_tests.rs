// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Restart sealing tests: node registry rows (`busbar.node.v1`), stable identity, break notice, and journal walk.

use super::*;
use crate::audit::{Sealed, Unit};
use busbar_crypto::DelegatedSigner;

#[test]
fn the_node_rows_are_rc1s() {
    let assignment = Assignment {
        id: 7,
        epoch: 1,
        writer: [9; 16],
    };
    let bytes = assignment.bytes();
    assert_eq!(&bytes[..8], b"BBNODE01");
    assert_eq!(bytes[8..16], 7u64.to_be_bytes());
    assert_eq!(bytes[16..24], 1u64.to_be_bytes());
    assert_eq!(bytes.len(), 40);
    assert_eq!(Assignment::parse(&bytes), Some(assignment));
    assert_eq!(
        Assignment::parse(
            &Assignment {
                id: 0,
                ..assignment
            }
            .bytes()
        ),
        None
    );
    let held = lease([3; 16], 9_000);
    assert_eq!(held.len(), 24);
    assert_eq!(held[16..], 9_000u64.to_be_bytes());
    assert_eq!(lease_expiry(&held), Some(9_000));
    let mark = fence_mark(5, &[2, 7]);
    assert_eq!(&mark[..8], b"BBFENCE1");
    assert_eq!(parse_fence(&mark), Some((5, vec![2, 7])));
    assert_eq!(parse_fence(&fence_mark(5, &[7, 2])), None, "not ascending");
    let clean = seal_row(8, 0, &3u64.to_be_bytes());
    assert_eq!(&clean[..8], b"BBSEAL01");
    assert_eq!(clean[8..16], 8u64.to_be_bytes());
    assert_eq!(clean[16], 0);
    assert_eq!(clean[17..], 3u64.to_be_bytes());
}

#[test]
fn the_stable_identity_file_is_rc1s() {
    let bytes = identity_bytes([7; 16]);
    assert_eq!(bytes.len(), 32);
    assert_eq!(&bytes[..8], b"BBNID001");
    assert_eq!(bytes[24..], busbar_crypto::sha256(&bytes[..24])[..8]);
    assert_eq!(
        parse_identity(&bytes),
        Some(format!("nid_{}", "07".repeat(16)))
    );
    let mut damaged = bytes;
    damaged[31] ^= 1;
    assert_eq!(parse_identity(&damaged), None);
    assert_eq!(parse_identity(&identity_bytes([0; 16])), None);
}

#[test]
fn a_break_notice_is_rc1s() {
    let notice = BreakBody {
        node: 7,
        sealer: 8,
        last_good: 2,
        unsealed_from: 3,
        unsealed_to: 4,
        journal_from: 5,
        journal_to: 6,
        reason: "span",
        detected_ms: 9,
        host: "h".to_owned(),
        crypto: "software".to_owned(),
        sig_alg: "ed25519".to_owned(),
        key_id: "0123456789abcdef".to_owned(),
        signature: vec![1; 64],
    };
    let bytes = notice.encode();
    assert_eq!(bytes[..4], 14u32.to_be_bytes());
    assert_eq!(&bytes[4..18], b"audit.break.v1");
    assert_eq!(bytes[18..26], 7u64.to_be_bytes());
    assert_eq!(bytes[26..34], 8u64.to_be_bytes());
    let preimage = notice.preimage();
    assert_eq!(&preimage[..22], b"busbar.audit.break.v1\0");
    assert_eq!(preimage[22..30], 8u64.to_be_bytes());
    assert_eq!(preimage[30..38], 7u64.to_be_bytes());
    assert!(
        !preimage.windows(64).any(|w| w == [1; 64]),
        "the signature is not signed over"
    );
}

/// A journal of node 7: its certificate line, then the lines and stamps `script` names, at positions from 1.
struct Book {
    deployment: LocalSigner,
    notary: DelegatedSigner,
    chain: super::super::chain::Chain,
    frames: Vec<Frame>,
    cert_at: u64,
}

impl Book {
    fn new() -> Self {
        let deployment = LocalSigner::from_seed(&[1; 32]).expect("a key");
        let notary = DelegatedSigner::generate().expect("a key");
        let mut chain = super::super::chain::Chain::default();
        let (_, line) = chain
            .link_cert(&deployment, &notary, 7, 1_000)
            .expect("certified");
        chain.push(line);
        let mut book = Self {
            deployment,
            notary,
            chain,
            frames: Vec::new(),
            cert_at: 1,
        };
        book.drain();
        book
    }

    fn drain(&mut self) {
        for (class, wall, body) in std::mem::take(&mut self.chain.pending) {
            let at = u64::try_from(self.frames.len()).expect("small") + 1;
            self.frames
                .push(Frame::link(class, 7, at, wall, body.to_vec(), [0; 32]));
        }
    }

    fn line(&mut self, ms: u64) {
        let sealed = Sealed {
            seq: 1,
            unit: Unit {
                key: Some("vk_1".into()),
                status: 200,
                arrived_ms: ms,
                ..Unit::default()
            },
            ..Sealed::default()
        };
        self.chain.link_unit(&sealed, 7, ms);
        self.drain();
    }

    /// The fingerprint journaled for chain line `seq`.
    fn fingerprint(&self, seq: u64) -> [u8; 32] {
        self.frames
            .iter()
            .find_map(|frame| {
                let mut r = super::super::body::Reader::new(&frame.body);
                r.text()?;
                r.text()?;
                (r.num()? == seq).then_some(())?;
                r.bytes32()?;
                r.bytes32()
            })
            .expect("the line is journaled")
    }

    fn stamp(&mut self, to: u64, kind: &str, host: &str, stamped_ms: u64) {
        let mut stamp = StampBody {
            node: 7,
            from: 1,
            to,
            fingerprint: self.fingerprint(to),
            kind: kind.to_owned(),
            sealer: 7,
            host: host.to_owned(),
            every: 1_000,
            stamped_ms,
            down_from_ms: 0,
            down_to_ms: 0,
            crypto: busbar_crypto::BACKEND.to_owned(),
            sig_alg: "ed25519".to_owned(),
            key_id: self.notary.public_key().key_id.to_string(),
            key_cert: self.cert_at,
            signature: Vec::new(),
        };
        self.notary
            .sign(&stamp.preimage(), &mut stamp.signature)
            .expect("signed");
        let at = u64::try_from(self.frames.len()).expect("small") + 1;
        self.frames.push(Frame::link(
            Class::Transaction,
            7,
            at,
            stamped_ms / 1000,
            stamp.encode(),
            [0; 32],
        ));
    }

    fn walk(&self, host: &str) -> Walked {
        walk(&self.frames, 7, host, self.deployment.public_key())
    }
}

#[test]
fn a_crash_leftover_after_a_live_page_of_this_host_is_clean() {
    let mut book = Book::new();
    book.line(2_000);
    book.stamp(2, "live", "h", 2_100);
    book.line(2_500);
    assert_eq!(
        book.walk("h"),
        Walked::Clean(CleanTail {
            from: 3,
            to: 3,
            fingerprint: book.fingerprint(3),
            every: 1_000,
            down_from_ms: 2_500,
        })
    );
    assert_eq!(book.walk("other"), Walked::Foreign("h".to_owned()));
}

#[test]
fn a_chain_every_page_vouches_for_has_nothing_to_seal() {
    let mut book = Book::new();
    book.line(2_000);
    book.line(2_500);
    book.stamp(3, "live", "h", 2_600);
    assert_eq!(book.walk("h"), Walked::Nothing { through: 3 });
}

#[test]
fn lines_after_the_final_page_or_no_page_or_a_forged_page_are_breaks() {
    let mut book = Book::new();
    book.line(2_000);
    book.stamp(2, "final", "h", 2_100);
    book.line(2_500);
    let Walked::Break(at) = book.walk("h") else {
        panic!("a break");
    };
    assert_eq!(
        (at.last_good, at.unsealed_to, at.reason),
        (2, 3, "after_final")
    );
    assert_eq!((at.journal_from, at.journal_to), (4, 4));

    let mut bare = Book::new();
    bare.line(2_000);
    let Walked::Break(at) = bare.walk("h") else {
        panic!("a break");
    };
    assert_eq!((at.last_good, at.reason), (0, "unanchored"));

    let mut forged = Book::new();
    forged.line(2_000);
    forged.stamp(2, "live", "h", 2_100);
    let last = forged.frames.len() - 1;
    let mut body = forged.frames[last].body.clone();
    let end = body.len() - 1;
    body[end] ^= 1;
    forged.frames[last] = Frame::link(Class::Transaction, 7, 3, 2, body, [0; 32]);
    forged.line(2_500);
    let Walked::Break(at) = forged.walk("h") else {
        panic!("a break");
    };
    assert_eq!(at.reason, "stamp");
}

#[test]
fn fix1_audit_records_with_no_line_that_reads_are_a_break() {
    let mut book = Book::new();
    book.line(2_000);
    book.stamp(2, "live", "h", 2_100);
    let broken = |at: u64, reason| {
        Walked::Break(BreakAt {
            last_good: 0,
            unsealed_to: 1,
            journal_from: at,
            journal_to: at,
            reason,
        })
    };
    let key = book.deployment.public_key();
    assert_eq!(walk(&book.frames[2..], 7, "h", key), broken(3, "stamp"));
    let cut = book.frames[1].body[..4 + LINK_TAG.len()].to_vec();
    let frame = Frame::link(Class::Transaction, 7, 1, 2, cut, [0; 32]);
    assert_eq!(walk(&[frame], 7, "h", key), broken(1, "decode"));
    assert_eq!(walk(&[], 7, "h", key), Walked::Nothing { through: 0 });
}

#[test]
fn fix1_a_node_whose_identity_claim_was_taken_over_stops_renewing() {
    let (store, _held) = crate::journal::fixture::store("fix1-restart-claim");
    crate::journal::fixture::run(async {
        let node = Registry::register(&store, 7, "h", Some("fix1-node"))
            .await
            .expect("registers");
        assert_eq!(node.renew().await, Ok(()));
        let taker = Assignment {
            id: 8,
            epoch: 1,
            writer: [9; 16],
        }
        .bytes();
        let claim = key("claim:", b"fix1-node");
        let ops = [put(&node.scope, SCHEMA, &claim, &taker)];
        store.commit(&ops).await.expect("the claim is taken over");
        assert!(node.renew().await.is_err());
    });
}
