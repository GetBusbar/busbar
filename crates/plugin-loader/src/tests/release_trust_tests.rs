// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::sign::{parse_release_keys, sha256_hex, FirstPartyKey};
use busbar_contract::crypto::ecdsa_p256;
use busbar_contract::json::{self, JsonValueMutTrait};

pub(crate) enum TestSigner {
    P256(ecdsa_p256::KeyPair),
    Ed25519(crate::sign::SigningKey),
}

impl TestSigner {
    pub(crate) fn p256() -> Self {
        let pkcs8 = ecdsa_p256::generate_pkcs8().unwrap();
        TestSigner::P256(ecdsa_p256::from_pkcs8(&pkcs8).unwrap())
    }

    pub(crate) fn ed25519(seed: u8) -> Self {
        TestSigner::Ed25519(crate::sign::SigningKey::from_bytes(&[seed; 32]))
    }

    pub(crate) fn key(&self) -> ReleaseKey {
        match self {
            TestSigner::P256(p) => ReleaseKey::P256(p.public_key()),
            TestSigner::Ed25519(k) => ReleaseKey::Ed25519(k.verifying_key()),
        }
    }

    pub(crate) fn id(&self) -> String {
        wire::key_id(&self.key())
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            TestSigner::P256(p) => p.sign_asn1(msg).unwrap(),
            TestSigner::Ed25519(k) => {
                use crate::sign::Signer as _;
                k.sign(msg).to_bytes().to_vec()
            }
        }
    }

    pub(crate) fn root(&self, id: &str) -> FirstPartyKey {
        FirstPartyKey {
            id: id.to_string(),
            key: self.key(),
        }
    }
}

pub(crate) const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

pub(crate) fn checks() -> Checks {
    Checks {
        now: NOW,
        keys_floor: 0,
        enforce_expiry: true,
    }
}

pub(crate) fn keys_doc(signers: &[&TestSigner]) -> KeysDoc {
    KeysDoc {
        version: 1,
        expires: NOW + 90 * DAY,
        keys: signers.iter().map(|s| (s.id(), s.key())).collect(),
        roles: [(
            PLUGINS_ROLE.to_string(),
            Role {
                keyids: signers.iter().map(|s| s.id()).collect(),
                threshold: 1,
            },
        )]
        .into(),
        ..KeysDoc::default()
    }
}

pub(crate) fn seal_keys(doc: &KeysDoc, by: &[&TestSigner]) -> Vec<u8> {
    let signed = wire::keys_signed(doc);
    let bytes = wire::canonical(&signed).unwrap();
    let sigs: Vec<(String, Vec<u8>)> = by.iter().map(|s| (s.id(), s.sign(&bytes))).collect();
    wire::write_envelope(&signed, &sigs).unwrap()
}

pub(crate) fn targets_doc(entries: Vec<Target>) -> TargetsDoc {
    TargetsDoc {
        role: PLUGINS_ROLE.to_string(),
        version: 1,
        expires: NOW + 365 * DAY,
        targets: entries,
    }
}

pub(crate) fn seal_targets(doc: &TargetsDoc, by: &[&TestSigner]) -> Vec<u8> {
    let signed = wire::targets_signed(doc);
    let bytes = wire::canonical(&signed).unwrap();
    let sigs: Vec<(String, Vec<u8>)> = by.iter().map(|s| (s.id(), s.sign(&bytes))).collect();
    wire::write_envelope(&signed, &sigs).unwrap()
}

pub(crate) fn entry(name: &str, version: &str, target: &str, sha256: &str) -> Target {
    Target {
        name: name.into(),
        version: version.into(),
        target: target.into(),
        sha256: sha256.into(),
        length: 7,
        attest: None,
    }
}

const NAME: &str = "busbar-store-alpha";
const VERSION: &str = "1.6.0";

fn artefact() -> String {
    sha256_hex(b"canonical manifest bytes")
}

fn subject(sha: &str) -> Subject<'_> {
    Subject {
        name: NAME,
        version: VERSION,
        target: PLUGIN_TARGET,
        sha256: sha,
        lib_sha256: "00",
    }
}

struct World {
    kms: TestSigner,
    piv: TestSigner,
    signer: TestSigner,
}

impl World {
    fn new() -> Self {
        World {
            kms: TestSigner::p256(),
            piv: TestSigner::p256(),
            signer: TestSigner::p256(),
        }
    }

    fn roots(&self) -> Vec<FirstPartyKey> {
        vec![
            self.kms.root("busbar-plugins-root"),
            self.piv.root("busbar-plugins-2026a"),
        ]
    }

    fn release(&self, root: &TestSigner) -> (Vec<u8>, Vec<u8>) {
        let keys = seal_keys(&keys_doc(&[&self.signer]), &[root]);
        let targets = seal_targets(
            &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
            &[&self.signer],
        );
        (keys, targets)
    }

    fn verify(
        &self,
        keys: &[u8],
        targets: &[u8],
        sha: &str,
        checks: Checks,
    ) -> Result<Verified, SealRefusal> {
        verify_release(&self.roots(), Seal { keys, targets }, subject(sha), checks)
    }
}

#[test]
fn a_release_vouched_for_by_the_kms_root_loads() {
    let w = World::new();
    let (keys, targets) = w.release(&w.kms);
    let v = w
        .verify(&keys, &targets, &artefact(), checks())
        .expect("the chain holds");
    assert_eq!(v.root, "busbar-plugins-root");
    assert_eq!(v.signers, vec![w.signer.id()]);
    assert_eq!((v.keys_version, v.targets_version), (1, 1));
}

#[test]
fn the_same_release_vouched_for_by_the_piv_root_loads() {
    let w = World::new();
    let (keys, targets) = w.release(&w.piv);
    let v = w
        .verify(&keys, &targets, &artefact(), checks())
        .expect("the chain holds");
    assert_eq!(v.root, "busbar-plugins-2026a");
}

#[test]
fn a_root_key_may_also_be_the_release_signer() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.piv]), &[&w.piv]);
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&w.piv],
    );
    w.verify(&keys, &targets, &artefact(), checks())
        .expect("the PIV root signs both documents");
}

#[test]
fn an_ed25519_root_and_signer_still_verify() {
    let (root, signer) = (TestSigner::ed25519(7), TestSigner::ed25519(8));
    let keys = seal_keys(&keys_doc(&[&signer]), &[&root]);
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&signer],
    );
    verify_release(
        &[root.root("run-key")],
        Seal {
            keys: &keys,
            targets: &targets,
        },
        subject(&artefact()),
        checks(),
    )
    .expect("ed25519 is kept beside P-256");
}

#[test]
fn an_altered_artefact_is_refused() {
    let w = World::new();
    let (keys, targets) = w.release(&w.kms);
    let altered = sha256_hex(b"canonical manifest bytes, one byte changed");
    let e = w.verify(&keys, &targets, &altered, checks()).unwrap_err();
    assert!(matches!(e, SealRefusal::HashMismatch { .. }), "{e:?}");
    assert_eq!(e.code(), "hash-mismatch");
}

#[test]
fn an_artefact_the_release_does_not_list_is_refused() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let targets = seal_targets(
        &targets_doc(vec![entry(
            "busbar-store-beta",
            VERSION,
            PLUGIN_TARGET,
            &artefact(),
        )]),
        &[&w.signer],
    );
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert_eq!(
        e,
        SealRefusal::Unlisted {
            name: NAME.into(),
            version: VERSION.into()
        }
    );
}

#[test]
fn an_artefact_listed_only_for_another_target_is_refused() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let targets = seal_targets(
        &targets_doc(vec![entry(
            NAME,
            VERSION,
            "riscv64gc-unknown-linux-gnu",
            &artefact(),
        )]),
        &[&w.signer],
    );
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert!(
        matches!(&e, SealRefusal::WrongTarget { listed, target, .. }
            if listed == &["riscv64gc-unknown-linux-gnu".to_string()] && target == PLUGIN_TARGET),
        "{e:?}"
    );
}

#[test]
fn a_release_signed_by_a_key_the_keys_document_does_not_name_is_refused() {
    let w = World::new();
    let stranger = TestSigner::p256();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&stranger],
    );
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert!(
        matches!(
            e,
            SealRefusal::TargetsSignature {
                valid: 0,
                threshold: 1,
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn a_keys_document_signed_by_a_key_that_is_not_a_root_is_refused() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.signer]);
    let (_, targets) = w.release(&w.kms);
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert_eq!(
        e,
        SealRefusal::KeysSignature {
            roots: vec!["busbar-plugins-root".into(), "busbar-plugins-2026a".into()]
        }
    );
}

#[test]
fn a_forged_retired_root_keyid_is_not_authenticated_as_a_retired_signature() {
    let w = World::new();
    let retired = FirstPartyKey {
        id: "retired-root".into(),
        key: ReleaseKey::Ed25519(
            crate::sign::public_key_from_hex(crate::sign::RETIRED_RELEASE_KEYS[0].0).unwrap(),
        ),
    };
    assert!(retired.retired_reason().is_some());
    let (keys, targets) = w.release(&w.kms);
    let mut envelope = json::parse_value(&keys).unwrap();
    envelope["signatures"][0]["keyid"] = json::json!(wire::key_id(&retired.key));
    let forged = json::to_vec(&envelope).unwrap();
    assert!(matches!(
        verify_release(
            std::slice::from_ref(&retired),
            Seal {
                keys: &forged,
                targets: &targets
            },
            subject(&artefact()),
            checks(),
        ),
        Err(SealRefusal::KeysSignature { .. })
    ));

    let mut valid = json::parse_value(&keys).unwrap();
    valid["signatures"]
        .as_array_mut()
        .unwrap()
        .push(envelope["signatures"][0].clone());
    let valid = json::to_vec(&valid).unwrap();
    let mut roots = w.roots();
    roots.push(retired);
    verify_release(
        &roots,
        Seal {
            keys: &valid,
            targets: &targets,
        },
        subject(&artefact()),
        checks(),
    )
    .expect("a forged retired-root key id does not override a valid current root");
}

#[test]
fn a_keys_document_altered_after_the_root_signed_it_is_refused() {
    let w = World::new();
    let stranger = TestSigner::p256();
    let honest = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);

    let mut env = json::parse_value(&honest).unwrap();
    env["signed"] = wire::keys_signed(&keys_doc(&[&stranger]));
    let forged = json::to_vec(&env).unwrap();
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&stranger],
    );
    let e = w
        .verify(&forged, &targets, &artefact(), checks())
        .unwrap_err();
    assert!(matches!(e, SealRefusal::KeysSignature { .. }), "{e:?}");
}

#[test]
fn an_expired_keys_document_is_refused() {
    let w = World::new();
    let (keys, targets) = w.release(&w.kms);
    let later = Checks {
        now: NOW + 90 * DAY,
        ..checks()
    };
    let e = w.verify(&keys, &targets, &artefact(), later).unwrap_err();
    assert!(matches!(e, SealRefusal::KeysExpired { .. }), "{e:?}");
}

#[test]
fn an_expired_release_manifest_is_refused() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let mut doc = targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]);
    doc.expires = NOW;
    let targets = seal_targets(&doc, &[&w.signer]);
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert!(matches!(e, SealRefusal::TargetsExpired { .. }), "{e:?}");
}

#[test]
fn at_boot_expired_documents_are_not_judged() {
    let w = World::new();
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let mut doc = targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]);
    doc.expires = NOW + 30 * DAY;
    let targets = seal_targets(&doc, &[&w.signer]);
    let boot = Checks {
        now: NOW + 400 * DAY,
        enforce_expiry: false,
        ..checks()
    };
    w.verify(&keys, &targets, &artefact(), boot)
        .expect("an installed plugin keeps loading after its documents expire");
    let install = Checks {
        enforce_expiry: true,
        ..boot
    };
    assert!(matches!(
        w.verify(&keys, &targets, &artefact(), install),
        Err(SealRefusal::KeysExpired { .. })
    ));
}

#[test]
fn at_boot_a_revocation_is_refused_though_the_keys_document_has_expired() {
    let w = World::new();
    let boot = Checks {
        now: NOW + 400 * DAY,
        enforce_expiry: false,
        ..checks()
    };
    let (_, targets) = w.release(&w.kms);
    let mut doc = keys_doc(&[&w.signer]);
    doc.revoked_digests.insert(artefact(), "pulled".into());
    let keys = seal_keys(&doc, &[&w.kms]);
    assert!(matches!(
        w.verify(&keys, &targets, &artefact(), boot),
        Err(SealRefusal::DigestRevoked { .. })
    ));
    let mut doc = keys_doc(&[&w.signer]);
    doc.revoked_keyids.insert(w.signer.id());
    let keys = seal_keys(&doc, &[&w.kms]);
    assert!(matches!(
        w.verify(&keys, &targets, &artefact(), boot),
        Err(SealRefusal::SignerRevoked { .. })
    ));
}

#[test]
fn a_keys_document_older_than_one_already_accepted_is_refused() {
    let w = World::new();
    let (keys, targets) = w.release(&w.kms);
    let floored = Checks {
        keys_floor: 2,
        ..checks()
    };
    let e = w.verify(&keys, &targets, &artefact(), floored).unwrap_err();
    assert_eq!(
        e,
        SealRefusal::KeysRollback {
            version: 1,
            floor: 2
        }
    );
    let same = Checks {
        keys_floor: 1,
        ..checks()
    };
    w.verify(&keys, &targets, &artefact(), same)
        .expect("the version already accepted still loads");
}

#[test]
fn a_release_signed_by_a_revoked_signer_is_refused() {
    let w = World::new();
    let mut doc = keys_doc(&[&w.signer]);
    doc.revoked_keyids.insert(w.signer.id());
    let keys = seal_keys(&doc, &[&w.kms]);
    let (_, targets) = w.release(&w.kms);
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert_eq!(
        e,
        SealRefusal::SignerRevoked {
            keyids: vec![w.signer.id()]
        }
    );
}

/// THREAT_MODEL.md:276-281 (T9 root lifecycle): a root-signed keys document can revoke delegated
/// release signers but cannot revoke an embedded engine root. A keys document validly signed by a
/// root that lists that root's own key id (and the other embedded root's) in `revoked_keyids`
/// still vouches: root vouching never reads the keys document's revocations, which apply only to
/// release-manifest signers.
#[test]
fn a_root_signed_keys_document_cannot_revoke_an_embedded_engine_root() {
    let w = World::new();
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&w.signer],
    );
    for (root, root_id) in [
        (&w.kms, "busbar-plugins-root"),
        (&w.piv, "busbar-plugins-2026a"),
    ] {
        let mut doc = keys_doc(&[&w.signer]);
        doc.revoked_keyids.insert(w.kms.id());
        doc.revoked_keyids.insert(w.piv.id());
        let keys = seal_keys(&doc, &[root]);
        let decoded = wire::read_keys(&keys).unwrap().doc;
        assert!(
            decoded.revoked_keyids.contains(&root.id()),
            "the signed keys document carries the revocation of its own root"
        );
        let v = w
            .verify(&keys, &targets, &artefact(), checks())
            .expect("a keys document cannot revoke the embedded root that vouches for it");
        assert_eq!(v.root, root_id);
        assert_eq!(v.signers, vec![w.signer.id()]);
    }
}

#[test]
fn the_permanently_retired_public_key_stays_retired_when_delegated() {
    let w = World::new();
    let (retired_hex, why) = crate::sign::RETIRED_RELEASE_KEYS[0];
    let retired_key = ReleaseKey::Ed25519(crate::sign::public_key_from_hex(retired_hex).unwrap());
    let retired_id = wire::key_id(&retired_key);
    let mut doc = keys_doc(&[&w.signer]);
    doc.keys.insert(retired_id.clone(), retired_key.clone());
    doc.roles
        .get_mut(PLUGINS_ROLE)
        .unwrap()
        .keyids
        .push(retired_id.clone());
    let keys = seal_keys(&doc, &[&w.kms]);
    let decoded = wire::read_keys(&keys).unwrap().doc;
    assert!(!decoded.revoked_keyids.contains(&retired_id));
    assert_eq!(decoded.keys[&retired_id].retired_reason(), Some(why));
    assert_eq!(w.signer.key().retired_reason(), None);

    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&w.signer],
    );
    let mut forged = json::parse_value(&targets).unwrap();
    forged["signatures"][0]["keyid"] = json::json!(retired_id);
    let forged_bytes = json::to_vec(&forged).unwrap();
    assert!(matches!(
        w.verify(&keys, &forged_bytes, &artefact(), checks()),
        Err(SealRefusal::TargetsSignature { valid: 0, .. })
    ));

    let mut valid = json::parse_value(&targets).unwrap();
    valid["signatures"]
        .as_array_mut()
        .unwrap()
        .push(forged["signatures"][0].clone());
    w.verify(&keys, &json::to_vec(&valid).unwrap(), &artefact(), checks())
        .expect("a forged retired signer id cannot poison a valid current signer");
}

#[test]
fn a_revoked_digest_is_refused_though_the_release_lists_it() {
    let w = World::new();
    let mut doc = keys_doc(&[&w.signer]);
    doc.revoked_digests
        .insert(artefact(), "pulled for a defect".into());
    let keys = seal_keys(&doc, &[&w.kms]);
    let (_, targets) = w.release(&w.kms);
    let e = w
        .verify(&keys, &targets, &artefact(), checks())
        .unwrap_err();
    assert!(
        matches!(&e, SealRefusal::DigestRevoked { why, .. } if why == "pulled for a defect"),
        "{e:?}"
    );
}

#[test]
fn a_revoked_library_digest_is_refused_even_when_the_manifest_digest_is_current() {
    let w = World::new();
    let library_digest = sha256_hex(b"revoked library bytes");
    let mut doc = keys_doc(&[&w.signer]);
    doc.revoked_digests
        .insert(library_digest.clone(), "library pulled".into());
    let keys = seal_keys(&doc, &[&w.kms]);
    let (_, targets) = w.release(&w.kms);
    let manifest_digest = artefact();
    let mut plugin = subject(&manifest_digest);
    plugin.lib_sha256 = &library_digest;
    assert_eq!(
        verify_release(
            &w.roots(),
            Seal {
                keys: &keys,
                targets: &targets
            },
            plugin,
            checks()
        ),
        Err(SealRefusal::DigestRevoked {
            digest: library_digest,
            why: "library pulled".into(),
        })
    );
}

#[test]
fn a_role_with_a_zero_threshold_or_no_signers_trusts_nothing() {
    let w = World::new();
    let (_, targets) = w.release(&w.kms);
    for broken in [0u64, 1] {
        let mut doc = keys_doc(&[&w.signer]);
        let role = doc.roles.get_mut(PLUGINS_ROLE).unwrap();
        if broken == 0 {
            role.threshold = 0;
        } else {
            role.keyids.clear();
        }
        let keys = seal_keys(&doc, &[&w.kms]);
        let e = w
            .verify(&keys, &targets, &artefact(), checks())
            .unwrap_err();
        assert!(matches!(e, SealRefusal::NoRole { .. }), "{e:?}");
    }
}

#[test]
fn every_refusal_is_explained_and_coded() {
    let all = [
        SealRefusal::Malformed {
            doc: "keys document",
            why: "x".into(),
        },
        SealRefusal::KeysSignature {
            roots: vec!["r".into()],
        },
        SealRefusal::RetiredRoot {
            id: "retired-root".into(),
            why: "compromised release key".into(),
        },
        SealRefusal::RetiredSigner {
            id: "retired-signer".into(),
            why: "compromised release key".into(),
        },
        SealRefusal::KeysExpired {
            version: 1,
            expires: NOW,
            now: NOW,
        },
        SealRefusal::KeysRollback {
            version: 1,
            floor: 2,
        },
        SealRefusal::NoRole {
            role: PLUGINS_ROLE.into(),
        },
        SealRefusal::TargetsSignature {
            role: PLUGINS_ROLE.into(),
            threshold: 1,
            valid: 0,
        },
        SealRefusal::SignerRevoked {
            keyids: vec!["k".into()],
        },
        SealRefusal::TargetsExpired {
            version: 1,
            expires: NOW,
            now: NOW,
        },
        SealRefusal::DigestRevoked {
            digest: "d".into(),
            why: "w".into(),
        },
        SealRefusal::Unlisted {
            name: NAME.into(),
            version: VERSION.into(),
        },
        SealRefusal::WrongTarget {
            name: NAME.into(),
            version: VERSION.into(),
            target: "t".into(),
            listed: vec![],
        },
        SealRefusal::HashMismatch {
            name: NAME.into(),
            version: VERSION.into(),
            target: "t".into(),
            listed: "a".into(),
            actual: "b".into(),
        },
    ];
    let codes: std::collections::BTreeSet<&str> = all.iter().map(SealRefusal::code).collect();
    assert_eq!(
        codes.len(),
        all.len(),
        "every refusal has its own audit code"
    );
    for r in &all {
        assert!(r.to_string().len() > 60, "{r:?} explains itself: {r}");
    }
}

#[test]
fn canonical_json_is_sorted_compact_and_matches_python() {
    let v = json::json!({"b": [1, "x\"y\\z"], "a": {"d": true, "c": null}});

    assert_eq!(
        String::from_utf8(wire::canonical(&v).unwrap()).unwrap(),
        r#"{"a":{"c":null,"d":true},"b":[1,"x\"y\\z"]}"#
    );
    assert!(wire::canonical(&json::json!(1.5)).is_err(), "no floats");
    assert!(wire::canonical(&json::json!(-1)).is_err(), "no negatives");
    assert!(
        wire::canonical(&json::json!("caf\u{e9}")).is_err(),
        "ASCII only"
    );
    assert!(
        wire::canonical(&json::json!("a\nb")).is_err(),
        "no control characters"
    );
}

/// Pins the canonical bytes written by the hand writer:
/// byte-ordered keys at every depth, empty containers, `u64::MAX`, and `\` and `"` escaped in keys
/// and values.
#[test]
fn canonical_json_bytes_are_pinned_before_the_crate_swap() {
    let v = json::json!({
        "z": [],
        "_type": "targets",
        "B": {},
        "a": [{"y": 18_446_744_073_709_551_615_u64, "x": 0}],
        "k\\": "v\\\"",
        "A": false,
    });
    assert_eq!(
        String::from_utf8(wire::canonical(&v).unwrap()).unwrap(),
        r#"{"A":false,"B":{},"_type":"targets","a":[{"x":0,"y":18446744073709551615}],"k\\":"v\\\"","z":[]}"#
    );
}

/// Escaped-byte order of keys differs from the
/// Python (securesystemslib) order only for a key holding `"` or a key followed by a longer key
/// that continues with a space or `!`. So such keys leave the canonical subset: refused and
/// explained, never signed in an order a Python verifier would not reproduce. Named change, red on
/// a writer that sorts raw bytes and accepted them.
#[test]
fn canonical_json_refuses_keys_whose_byte_order_differs_from_python() {
    for key in ["a b", "a!", "a\"", " ", "!"] {
        let mut map = json::Map::new();
        map.insert(key, json::json!(1));
        let err = wire::canonical(&json::Value::from(map))
            .expect_err("a key outside the canonical key set is refused");
        assert!(err.contains("key"), "{key:?}: {err}");
    }
    // Values keep the whole printable-ASCII subset.
    assert_eq!(
        String::from_utf8(wire::canonical(&json::json!({"a": "x y!\""})).unwrap()).unwrap(),
        r#"{"a":"x y!\""}"#
    );
}

#[test]
fn times_are_utc_seconds_both_ways() {
    assert_eq!(wire::parse_time("1970-01-01T00:00:00Z"), Ok(0));
    assert_eq!(wire::parse_time("2027-01-15T08:00:00Z"), Ok(NOW));
    assert_eq!(wire::format_time(NOW), "2027-01-15T08:00:00Z");
    assert_eq!(
        wire::parse_time("2028-02-29T23:59:59Z").map(wire::format_time),
        Ok("2028-02-29T23:59:59Z".into())
    );
    for bad in [
        "2027-02-29T00:00:00Z",
        "2027-01-15 08:00:00Z",
        "2027-01-15T08:00:00+00:00",
        "2027-13-01T00:00:00Z",
        "2027-\u{e9}1-15T08:00:00Z",
    ] {
        assert!(wire::parse_time(bad).is_err(), "{bad:?}");
    }
}

/// DEPENDENCY-LADDER C10 (time 0.3) pins the release-document time grammar before the hand
/// parser goes: exactly `YYYY-MM-DDTHH:MM:SSZ`, upper-case `T` and `Z`, no sign, no fraction, no
/// leap second, nothing before the epoch.
#[test]
fn release_times_keep_the_fixed_twenty_byte_grammar() {
    assert_eq!(
        wire::parse_time("9999-12-31T23:59:59Z"),
        Ok(253_402_300_799)
    );
    assert_eq!(wire::parse_time("2100-02-28T00:00:00Z"), Ok(4_107_456_000));
    for bad in [
        "+2027-01-15T08:00:00Z",
        "2027-01-15t08:00:00Z",
        "2027-01-15T08:00:00z",
        "2027-01-15T08:00:00.000Z",
        "2027-01-15T08:00:60Z",
        "2027-01-15T24:00:00Z",
        "2027-01-15T08:60:00Z",
        "2027-1-15T08:00:00Z",
        "2027-01-00T08:00:00Z",
        "2100-02-29T00:00:00Z",
        "1969-12-31T23:59:59Z",
        "0000-01-01T00:00:00Z",
        "",
    ] {
        assert!(wire::parse_time(bad).is_err(), "{bad:?}");
    }
}

/// DEPENDENCY-LADDER C10: a release time past 9999-12-31T23:59:59Z has no four-digit-year
/// spelling, so it renders as that last second. Named change, red on the hand formatter, which
/// wrote a five-digit year that `parse_time` then refused.
#[test]
fn release_times_render_saturated_past_the_last_four_digit_year() {
    assert_eq!(wire::format_time(253_402_300_799), "9999-12-31T23:59:59Z");
    assert_eq!(wire::format_time(253_402_300_800), "9999-12-31T23:59:59Z");
    assert_eq!(wire::format_time(u64::MAX), "9999-12-31T23:59:59Z");
}

#[test]
fn a_key_id_is_the_sha256_of_its_canonical_key_object() {
    let k = TestSigner::ed25519(3).key();
    let obj = format!(
        r#"{{"keytype":"ed25519","keyval":{{"public":"{}"}},"scheme":"ed25519"}}"#,
        k.public_hex()
    );
    assert_eq!(wire::key_id(&k), sha256_hex(obj.as_bytes()));
}

#[test]
fn a_document_with_an_unknown_field_or_spec_version_is_refused() {
    let w = World::new();
    let mut signed = wire::keys_signed(&keys_doc(&[&w.signer]));
    signed["extra"] = json::json!(1);
    let env = wire::write_envelope(&signed, &[]).unwrap();
    assert!(wire::read_keys(&env)
        .unwrap_err()
        .contains("unknown field 'extra'"));
    let mut signed = wire::keys_signed(&keys_doc(&[&w.signer]));
    signed["spec_version"] = json::json!("9");
    let env = wire::write_envelope(&signed, &[]).unwrap();
    assert!(wire::read_keys(&env).unwrap_err().contains("spec_version"));
}

#[test]
fn unknown_fields_in_keys_signatures_and_target_details_are_refused() {
    let signer = TestSigner::ed25519(8);
    for nested in [false, true] {
        let mut key = wire::key_object(&signer.key());
        if nested {
            key["keyval"]["extra"] = json::json!("unsupported");
        } else {
            key["extra"] = json::json!("unsupported");
        }
        assert!(
            wire::read_key_object(&crate::verification::Verifier::unrestricted(), &key)
                .unwrap_err()
                .to_string()
                .contains("unknown field 'extra'")
        );
    }

    let keys = seal_keys(&keys_doc(&[&signer]), &[&signer]);
    let mut envelope = json::parse_value(&keys).unwrap();
    envelope["signatures"][0]["extra"] = json::json!("unsupported");
    assert!(wire::read_keys(&json::to_vec(&envelope).unwrap())
        .unwrap_err()
        .contains("unknown field 'extra'"));

    for nested in ["custom", "hashes"] {
        let mut signed = wire::targets_signed(&targets_doc(vec![entry(
            NAME,
            VERSION,
            PLUGIN_TARGET,
            &artefact(),
        )]));
        let path = format!("{NAME}/{VERSION}/{PLUGIN_TARGET}");
        signed["targets"][&path][nested]["extra"] = json::json!("unsupported");
        let envelope = wire::write_envelope(&signed, &[]).unwrap();
        assert!(wire::read_targets(&envelope)
            .unwrap_err()
            .contains("unknown field 'extra'"));
    }
}

#[test]
fn malformed_revocation_lists_are_refused_instead_of_ignored() {
    let signer = TestSigner::ed25519(8);
    for (field, value) in [
        ("keyids", json::json!("revoked-key")),
        ("keyids", json::json!(null)),
        ("digests", json::json!(["revoked-digest"])),
        ("digests", json::json!(null)),
    ] {
        let mut signed = wire::keys_signed(&keys_doc(&[&signer]));
        signed["revocations"][field] = value;
        let envelope = wire::write_envelope(&signed, &[]).unwrap();
        assert!(
            wire::read_keys(&envelope).is_err(),
            "malformed revocations.{field} must not become an empty revocation set"
        );
    }
}

#[test]
fn repeating_a_signature_does_not_satisfy_a_two_signer_threshold() {
    let root = TestSigner::ed25519(7);
    let signer = TestSigner::ed25519(8);
    let other = TestSigner::ed25519(9);
    let mut doc = keys_doc(&[&signer, &other]);
    doc.roles.get_mut(PLUGINS_ROLE).unwrap().threshold = 2;
    let keys = seal_keys(&doc, &[&root]);
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&signer, &signer],
    );
    assert!(matches!(
        verify_release(
            &[root.root("test-root")],
            Seal {
                keys: &keys,
                targets: &targets
            },
            subject(&artefact()),
            checks()
        ),
        Err(SealRefusal::TargetsSignature {
            threshold: 2,
            valid: 1,
            ..
        })
    ));
}

#[test]
fn distinct_signers_of_different_algorithms_satisfy_the_role_threshold() {
    let root = TestSigner::ed25519(7);
    let first = TestSigner::p256();
    let second = TestSigner::ed25519(9);
    let mut doc = keys_doc(&[&first, &second]);
    doc.roles.get_mut(PLUGINS_ROLE).unwrap().threshold = 2;
    let keys = seal_keys(&doc, &[&root]);
    let targets = seal_targets(
        &targets_doc(vec![entry(NAME, VERSION, PLUGIN_TARGET, &artefact())]),
        &[&first, &second],
    );
    let verified = verify_release(
        &[root.root("test-root")],
        Seal {
            keys: &keys,
            targets: &targets,
        },
        subject(&artefact()),
        checks(),
    )
    .expect("two distinct authorized signers satisfy a threshold of two");
    assert_eq!(verified.signers, vec![first.id(), second.id()]);
}

#[test]
fn a_seal_round_trip_preserves_the_verified_chain_and_expiry_boundary() {
    let w = World::new();
    let (keys, targets) = w.release(&w.kms);
    let signature = wire::write_seal(&keys, &targets).unwrap();
    let (keys, targets) = wire::read_seal(&signature).unwrap().unwrap();
    let seal = Seal {
        keys: &keys,
        targets: &targets,
    };
    w.verify(&keys, &targets, &artefact(), checks()).unwrap();
    assert_eq!(wire::sealed_keys_version(&signature), Some(1));
    assert_eq!(check_fresh(seal, NOW + 90 * DAY - 1), Ok(()));
    assert!(matches!(
        check_fresh(seal, NOW + 90 * DAY),
        Err(SealRefusal::KeysExpired { .. })
    ));
    assert!(wire::read_seal(&"00".repeat(64)).is_none());
    assert!(wire::read_seal("seal:{}").unwrap().is_err());
}

#[test]
fn the_root_key_list_names_its_algorithm_per_key() {
    let p = TestSigner::p256().key();
    let e = TestSigner::ed25519(4).key();
    let spec = format!(
        "busbar-plugins-root:p256:{},busbar-plugins-2026a:ed25519:{},legacy:{}",
        p.public_hex(),
        e.public_hex(),
        TestSigner::ed25519(5).key().public_hex()
    );
    let keys = parse_release_keys(&spec).expect("parses");
    assert_eq!(keys[0].id, "busbar-plugins-root");
    assert_eq!(keys[0].key, p);
    assert_eq!(keys[1].key, e);
    assert_eq!(keys[2].key.algorithm(), "ed25519");
    for bad in [
        format!("r:p256:{}", &p.public_hex()[2..]),
        format!("r:rsa:{}", p.public_hex()),
        format!("p256:{}", p.public_hex()),
        format!("r:p256:{}", "02".to_string() + &p.public_hex()[2..66]),
    ] {
        assert!(parse_release_keys(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_clock_before_the_epoch_reads_as_the_far_future_so_expiry_fails_closed() {
    let before = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
    assert_eq!(clock_secs(before), u64::MAX);
    assert_eq!(
        clock_secs(std::time::UNIX_EPOCH + std::time::Duration::from_secs(5)),
        5
    );
}

/// SERDE-JSON-EXIT r2 (DEP-3, ARC-6): release trust reads its documents through
/// `busbar_contract::json` and writes the canonical form by hand, so
/// neither file of the module names serde_json. The same bytes stay signed: every canonical-form
/// and signature test above runs unchanged on the new reader and writer.
#[test]
fn release_trust_names_no_serde_json() {
    for (file, text) in [
        (
            "release_trust/mod.rs",
            include_str!("../release_trust/mod.rs"),
        ),
        (
            "release_trust/wire.rs",
            include_str!("../release_trust/wire.rs"),
        ),
    ] {
        assert!(
            !text.contains("serde_json"),
            "{file} names serde_json; JSON goes through busbar_contract::json (DEP-3)"
        );
    }
}

fn gate_claim() -> Attest {
    Attest {
        backend: "fips".into(),
        gates: [
            ("crypto-graph".to_string(), "a".repeat(40)),
            ("fips-verify".to_string(), "b".repeat(40)),
        ]
        .into(),
    }
}

/// #260: the gate claim is signed in the target entry and read back exactly; the matched entry's
/// claim, not another target's, is the one a verification returns.
#[test]
fn an_attested_target_round_trips_and_the_matched_entry_carries_its_claim() {
    let w = World::new();
    let mut here = entry(NAME, VERSION, PLUGIN_TARGET, &artefact());
    here.attest = Some(gate_claim());
    let elsewhere = entry(NAME, VERSION, "other-unknown-target", &artefact());
    let doc = targets_doc(vec![here.clone(), elsewhere.clone()]);
    let targets = seal_targets(&doc, &[&w.signer]);
    let read = wire::read_targets(&targets).expect("an attested release manifest reads");
    assert!(read.doc.targets.contains(&here) && read.doc.targets.contains(&elsewhere));
    let keys = seal_keys(&keys_doc(&[&w.signer]), &[&w.kms]);
    let v = w
        .verify(&keys, &targets, &artefact(), checks())
        .expect("the chain holds");
    assert_eq!(v.attest, Some(gate_claim()));
    assert_eq!(fips_attested(v.attest.as_ref(), "fips"), Ok(()));
    assert!(fips_attested(v.attest.as_ref(), "software").is_err());
    assert!(fips_attested(None, "fips").is_err());

    let (keys, unattested) = w.release(&w.kms);
    let v = w
        .verify(&keys, &unattested, &artefact(), checks())
        .expect("an unattested chain still holds");
    assert_eq!(v.attest, None);
}

/// A malformed claim is a malformed signed document on every build: unknown field, bad backend,
/// empty gates, a gate name or commit outside its grammar.
#[test]
fn a_malformed_gate_claim_is_refused_as_a_malformed_release_manifest() {
    let good = wire::attest_value(&gate_claim());
    assert_eq!(wire::read_attest(&good), Ok(gate_claim()));
    let commit = "c".repeat(40);
    for bad in [
        json::json!({"backend": "fips", "gates": {"crypto-graph": commit}, "extra": 1}),
        json::json!({"backend": "FIPS", "gates": {"crypto-graph": commit}}),
        json::json!({"backend": "", "gates": {"crypto-graph": commit}}),
        json::json!({"backend": "toolongname", "gates": {"crypto-graph": commit}}),
        json::json!({"backend": "fips", "gates": {}}),
        json::json!({"backend": "fips", "gates": {"Crypto_Graph": commit}}),
        json::json!({"backend": "fips", "gates": {"crypto-graph": "abc123"}}),
        json::json!({"backend": "fips", "gates": {"crypto-graph": "C".repeat(40)}}),
        json::json!({"backend": "fips", "gates": {"crypto-graph": 7}}),
        json::json!({"gates": {"crypto-graph": commit}}),
        json::json!("fips"),
    ] {
        assert!(wire::read_attest(&bad).is_err(), "{bad:?}");
        let mut signed = wire::targets_signed(&targets_doc(vec![entry(
            NAME,
            VERSION,
            PLUGIN_TARGET,
            &artefact(),
        )]));
        let path = format!("{NAME}/{VERSION}/{PLUGIN_TARGET}");
        signed["targets"][&path]["custom"]["attest"] = bad.clone();
        let envelope = wire::write_envelope(&signed, &[]).unwrap();
        assert!(wire::read_targets(&envelope).is_err(), "{bad:?}");
    }
}
