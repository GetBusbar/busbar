// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::crypto::{LocalSigner, Signer};
use busbar_kernel_audit::notary_key::{
    notary_key_body, notary_key_from_journal_body, NotaryKeyRecord,
};
use busbar_kernel_audit::{AuditSigningKey, BootstrapSigner, Fingerprint, LiveSigner};

fn fixture() -> (NotaryKeyRecord, LocalSigner) {
    let key = AuditSigningKey::from_seed(&[7; 32]);
    let (_, grant) = key.into_grants(LiveSigner::SameAsBootstrap).unwrap();
    let bootstrap = BootstrapSigner::new(grant);
    let live = LocalSigner::from_seed(&[9; 32]).unwrap();
    let certificate = bootstrap
        .sign_notary_key(11, 1, Fingerprint::ZERO, live.public_key())
        .unwrap();
    let mut record = NotaryKeyRecord {
        node: 11,
        seq: 1,
        chained_ms: 123,
        prev_link: Fingerprint::ZERO,
        fingerprint: Fingerprint::ZERO,
        certificate,
    };
    record.fingerprint = record.recompute_fingerprint();
    (record, LocalSigner::from_seed(&[7; 32]).unwrap())
}

#[test]
fn bootstrap_certificate_round_trips_and_binds_node_sequence_and_predecessor() {
    let (record, bootstrap) = fixture();
    record.verify(bootstrap.public_key()).unwrap();
    let body = notary_key_body(&record).unwrap();
    assert_eq!(
        notary_key_from_journal_body(&body).unwrap(),
        Some(record.clone())
    );
    for field in 0..3 {
        let mut relocated = record.clone();
        match field {
            0 => relocated.node += 1,
            1 => relocated.seq += 1,
            _ => relocated.prev_link = Fingerprint([3; 32]),
        }
        relocated.fingerprint = relocated.recompute_fingerprint();
        assert!(relocated.verify(bootstrap.public_key()).is_err());
    }
    let other = LocalSigner::from_seed(&[10; 32]).unwrap();
    assert!(record.verify(other.public_key()).is_err());
}

#[test]
fn certificate_codec_refuses_truncation_trailing_data_and_corruption() {
    let (record, bootstrap) = fixture();
    let body = notary_key_body(&record).unwrap();
    // Once the complete recognized tag is present, every truncated body is malformed.
    let tag_end = 4 + "audit.notary_delegation.v1".len();
    for end in tag_end..body.len() {
        assert!(
            notary_key_from_journal_body(&body[..end]).is_err(),
            "end {end}"
        );
    }
    let mut trailing = body;
    trailing.push(0);
    assert!(notary_key_from_journal_body(&trailing).is_err());
    let mut unsupported = notary_key_body(&record).unwrap();
    unsupported[tag_end - 1] = b'2';
    assert!(
        notary_key_from_journal_body(&unsupported).is_err(),
        "a certificate of another version must not silently disappear"
    );
    let mut changed = record.clone();
    changed.chained_ms += 1;
    assert!(changed.verify(bootstrap.public_key()).is_err());
    changed = record.clone();
    changed.certificate.signature[0] ^= 1;
    changed.fingerprint = changed.recompute_fingerprint();
    assert!(changed.verify(bootstrap.public_key()).is_err());
    changed = record;
    changed.certificate.key_id = "0000000000000000".into();
    changed.fingerprint = changed.recompute_fingerprint();
    assert!(notary_key_from_journal_body(&notary_key_body(&changed).unwrap()).is_err());
}

#[test]
fn signature_preimage_has_literal_v2_framing() {
    let (record, _) = fixture();
    // Independent literal framing rather than calling a production frame helper.
    let mut expected = b"busbar.audit.notary_delegation.v1\0".to_vec();
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 8]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 11]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 8]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 32]);
    expected.extend_from_slice(&[0; 32]);
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 16]);
    expected.extend_from_slice(record.certificate.key_id.as_bytes());
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 7]);
    expected.extend_from_slice(b"ed25519");
    expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 32]);
    expected.extend_from_slice(&record.certificate.public_key);
    assert_eq!(
        record
            .certificate
            .preimage(record.node, record.seq, record.prev_link),
        expected
    );
}

#[test]
fn shared_linked_reader_and_head_preserve_certificate_positions() {
    use busbar_kernel_audit::linked_record::{
        chain_record_from_journal_body, verify_chained_rows, verify_chained_window,
        AuditChainRecord,
    };
    let (record, _) = fixture();
    let body = notary_key_body(&record).unwrap();
    let parsed = chain_record_from_journal_body(&body, &|_| None)
        .unwrap()
        .unwrap();
    assert_eq!(
        parsed,
        AuditChainRecord::NotaryKey(Box::new(record.clone()))
    );
    assert_eq!(parsed.node(), record.node);
    assert_eq!(parsed.chain_seq(), record.seq);
    assert_eq!(parsed.fingerprint().unwrap(), record.fingerprint);
    verify_chained_rows(std::slice::from_ref(&parsed)).unwrap();
    let mut later = record.clone();
    later.seq = 2;
    later.prev_link = record.fingerprint;
    later.fingerprint = later.recompute_fingerprint();
    // Chain integrity is intentionally separate from Bootstrap certificate authentication.
    let later = AuditChainRecord::NotaryKey(Box::new(later));
    verify_chained_rows(&[parsed.clone(), later.clone()]).unwrap();
    assert!(verify_chained_rows(std::slice::from_ref(&later)).is_err());
    verify_chained_window(std::slice::from_ref(&later)).unwrap();
    assert!(verify_chained_window(&[later, parsed]).is_err());
    let head = busbar_kernel_audit::journal::head_from_journal_body(&body)
        .unwrap()
        .unwrap();
    assert_eq!(head.node, record.node);
    assert_eq!(head.head.seq, record.seq);
    assert_eq!(head.head.hash, record.fingerprint.to_string());
    assert_eq!(head.prev_hash, "");
}

#[test]
fn certified_stamp_checks_exact_original_wal_identity_and_kind() {
    use busbar_kernel_audit::{Notary, Stamp, StampKind};
    let (record, bootstrap) = fixture();
    let live = LocalSigner::from_seed(&[9; 32]).unwrap();
    let (grant, _) = AuditSigningKey::from_seed(&[7; 32])
        .into_grants(LiveSigner::Delegated(Box::new(live)))
        .unwrap();
    let notary = Notary::new(grant);
    let page = Stamp {
        node: record.node,
        from: 1,
        to: 3,
        fingerprint: Fingerprint([4; 32]),
        kind: StampKind::Live,
        sealer: record.node,
        host: "certificate-test".into(),
        every: 1,
        stamped_ms: 140,
        down_from_ms: 0,
        down_to_ms: 0,
        crypto: String::new(),
        sig_alg: String::new(),
        key_id: String::new(),
        key_cert: 7,
        signature: Vec::new(),
    };
    let page = notary.sign_stamp(page).unwrap();
    record
        .verify_stamp_signature(record.node, 7, 10, &page, bootstrap.public_key())
        .unwrap();
    assert!(record
        .verify_stamp_signature(record.node, 8, 10, &page, bootstrap.public_key())
        .is_err());
    assert!(record
        .verify_stamp_signature(record.node, 7, 6, &page, bootstrap.public_key())
        .is_err());
    assert!(record
        .verify_stamp_signature(record.node + 1, 7, 10, &page, bootstrap.public_key())
        .is_err());
    let mut wrong = page;
    wrong.kind = StampKind::AfterRestart;
    // Even a valid delegated signature cannot authorize a restart page.
    let signer = LocalSigner::from_seed(&[9; 32]).unwrap();
    wrong.signature.clear();
    signer
        .sign(&wrong.preimage(), &mut wrong.signature)
        .unwrap();
    assert!(record
        .verify_stamp_signature(record.node, 7, 10, &wrong, bootstrap.public_key())
        .is_err());
}

/// FORMATS2 (designer 1A-switch (a), FORMATS-PUBLISHED-NAMES; 2A-sec co-reviews): the notary
/// certificate line, its signature domain and its record domain take names no build wrote before
/// (a dev build wrote `audit.notary_key.v2`, `busbar.audit.notary_key.v2` and
/// `busbar.audit.notary_key.record.v2`, and `.v1` before them); a line under the dev tag is never
/// read as a certificate.
#[test]
fn a_certificate_line_uses_names_no_build_wrote_before() {
    let (record, _) = fixture();
    let body = notary_key_body(&record).unwrap();
    let tag = b"audit.notary_delegation.v1";
    assert_eq!(&body[..4], &(tag.len() as u32).to_be_bytes());
    assert_eq!(&body[4..4 + tag.len()], tag);
    let domain = b"busbar.audit.notary_delegation.v1\0";
    let preimage = record
        .certificate
        .preimage(record.node, record.seq, record.prev_link);
    assert_eq!(&preimage[..domain.len()], domain);
    assert_eq!(
        busbar_kernel_audit::NOTARY_KEY_DOMAIN,
        "busbar.audit.notary_delegation.v1"
    );
    assert_eq!(
        busbar_kernel_audit::NOTARY_KEY_RECORD_DOMAIN,
        "busbar.audit.notary_delegation.record.v1"
    );
    let old = b"audit.notary_key.v2";
    let mut dev = (old.len() as u32).to_be_bytes().to_vec();
    dev.extend_from_slice(old);
    dev.extend_from_slice(&body[4 + tag.len()..]);
    assert!(
        !matches!(notary_key_from_journal_body(&dev), Ok(Some(_))),
        "a certificate line under the dev tag is read"
    );
}
