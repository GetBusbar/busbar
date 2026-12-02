// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W1-K10: the core trust book planes run on (IF §12.14): SIGHT, TRUST_SERVES, TRUST_STATE, `due`, TRUST_VERIFY
//! (today's `trust.verify` body), the operator's approve/revoke/release, durability across a restart, and the
//! TRUST_APPROVAL value reader.

use std::sync::Arc;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_contract::json::{json, JsonValueMutTrait as _, Value};
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::plane::{
    DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED, DISTRUST_UNKNOWN,
    DISTRUST_UNSIGHTED, SIGNED_ALGORITHM, SIGNED_MALFORMED_ROOT, SIGNED_NONE, SIGNED_NOT_BY_ROOT,
    SIGNED_VERIFIED,
};
use busbar_plugin_sdk::types::KindCode;

use super::*;
use crate::trust::book::TrustBook as Judge;
use crate::trust::demotion::DemotionRecord;

const PAYLOAD: &[u8] = br#"{"name":"peer","version":"1"}"#;
const KEY_INFO_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const NOW_MS: u64 = 1_800_000_000_000;

fn clock() -> u64 {
    NOW_MS
}

fn plane() -> Caller<'static> {
    Caller {
        plugin: "plane-a",
        kind: KindCode::Plane,
        name: "agents",
        instance: 1,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

fn key_info(k: &SigningKey) -> String {
    STANDARD.encode([&KEY_INFO_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

fn signature(k: &SigningKey, header: &Value, payload: &[u8]) -> Value {
    let protected = URL_SAFE_NO_PAD.encode(header.to_string());
    let input = format!("{protected}.{}", URL_SAFE_NO_PAD.encode(payload));
    let sig = k.sign(input.as_bytes());
    json!({ "protected": protected, "signature": URL_SAFE_NO_PAD.encode(sig) })
}

fn d(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn approvals() -> Vec<(String, TrustEntry)> {
    let remote = approval_entry(
        "trust.agents.remote",
        &json!({
            "root": {"mechanism": "jws_issuer_key", "key": key_info(&key(1))},
            "items": {"search": digest_text(&d(1))},
        }),
    )
    .expect("an approval");
    let plain = approval_entry("trust.agents.plain", &json!({})).expect("an empty approval");
    vec![("remote".to_owned(), remote), ("plain".to_owned(), plain)]
}

struct Rig {
    store: Arc<crate::persistence::facade::CoreStore>,
    audit: Arc<TrustAudit>,
}

impl Rig {
    async fn new() -> Self {
        Self {
            store: crate::real_store::core().await,
            audit: Arc::new(TrustAudit::recording()),
        }
    }

    /// A rig whose store is `backend` (a test that steps in between the record and its backend).
    async fn over(backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>) -> Self {
        Self {
            store: crate::real_store::core_over(backend).await,
            audit: Arc::new(TrustAudit::recording()),
        }
    }

    /// One process's durable trust record over the shared store (a restart or another replica is another one).
    fn record(&self) -> Arc<DemotionRecord> {
        let record = DemotionRecord::new();
        record
            .set_store(Arc::clone(&self.store))
            .expect("the record attaches to the store");
        Arc::new(record)
    }

    /// One process's book over the shared store, admitted with the approvals.
    async fn book(&self) -> CoreTrustBook {
        let book = CoreTrustBook::new(
            Arc::new(Judge::default()),
            self.record(),
            Arc::clone(&self.audit),
            clock,
        );
        book.admit("agents", approvals()).await.expect("admitted");
        book
    }
}

#[tokio::test]
async fn an_item_serves_at_its_approved_digest_and_drift_demotes_it() {
    let rig = Rig::new().await;
    let book = rig.book().await;
    let who = plane();
    assert_eq!(
        book.serves(&who, "remote", Some(("search", Some(d(1))))),
        DISTRUST_NONE
    );
    assert_eq!(
        book.serves(&who, "remote", Some(("search", Some(d(2))))),
        DISTRUST_CHANGED
    );
    assert_eq!(
        book.serves(&who, "remote", Some(("other", Some(d(1))))),
        DISTRUST_NOT_APPROVED
    );
    assert_eq!(book.serves(&who, "nobody", None), DISTRUST_UNKNOWN);

    book.sight(&who, "remote", None, &[("search", d(2))])
        .await
        .expect("a sighting");
    assert!(rig.audit.actions().contains(&AUDIT_TRUST_DRIFT.to_owned()));
    assert_eq!(
        book.serves(&who, "remote", Some(("search", Some(d(1))))),
        DISTRUST_CHANGED,
        "a drifted item stays refused, a revert included, until the operator decides it again"
    );

    let mut items = Vec::new();
    book.state(&who, "remote", &mut |item| {
        items.push((
            item.name.to_owned(),
            item.verdict,
            item.approved,
            item.sighted,
        ));
    });
    assert_eq!(
        items,
        vec![(
            "search".to_owned(),
            DISTRUST_CHANGED,
            Some(d(1)),
            Some(d(2))
        )]
    );

    book.approve("agents", "remote", "search", d(2))
        .await
        .expect("the operator approves the sighted digest");
    assert_eq!(
        book.serves(&who, "remote", Some(("search", None))),
        DISTRUST_NONE
    );
    assert_eq!(
        book.approve("agents", "remote", "search", d(3)).await,
        Err(RecordsDenied::Invalid),
        "an approval names the digest the operator reviewed, which must be the current sighting"
    );
    book.revoke("agents", "remote", "search")
        .await
        .expect("revoked");
    assert_eq!(
        book.serves(&who, "remote", Some(("search", None))),
        DISTRUST_NOT_APPROVED
    );
}

#[tokio::test]
async fn decisions_and_demotions_survive_a_restart() {
    let rig = Rig::new().await;
    let who = plane();
    {
        let book = rig.book().await;
        book.sight(&who, "remote", None, &[("search", d(2))])
            .await
            .expect("a sighting");
        book.sight(&who, "remote", None, &[("lookup", d(5))])
            .await
            .expect("a sighting");
        book.approve("agents", "remote", "lookup", d(5))
            .await
            .expect("approved");
    }
    let restarted = rig.book().await;
    assert_eq!(
        restarted.serves(&who, "remote", Some(("search", Some(d(1))))),
        DISTRUST_CHANGED,
        "the drift demotion is durable"
    );
    assert_eq!(
        restarted.serves(&who, "remote", Some(("lookup", Some(d(5))))),
        DISTRUST_NONE,
        "the operator's approval is durable"
    );
}

#[tokio::test]
async fn a_catalogue_that_moves_from_its_pin_quarantines_until_released() {
    let rig = Rig::new().await;
    let who = plane();
    let book = CoreTrustBook::new(
        Arc::new(Judge::default()),
        rig.record(),
        Arc::clone(&rig.audit),
        clock,
    );
    let pinned = approval_entry(
        "trust.agents.remote",
        &json!({
            "root": {"mechanism": "jws_issuer_key", "key": key_info(&key(1))},
            "fingerprint": digest_text(&d(7)),
        }),
    )
    .expect("an approval");
    book.admit("agents", vec![("remote".to_owned(), pinned)])
        .await
        .expect("admitted");
    book.sight(&who, "remote", Some(d(7)), &[])
        .await
        .expect("a sighting at the pin");
    book.approve("agents", "remote", "", d(7))
        .await
        .expect("the operator approves the counterparty");
    assert_eq!(book.serves(&who, "remote", None), DISTRUST_NONE);
    book.sight(&who, "remote", Some(d(8)), &[])
        .await
        .expect("a drifted sighting");
    assert_eq!(book.serves(&who, "remote", None), DISTRUST_QUARANTINED);
    assert!(rig.audit.actions().contains(&AUDIT_TRUST_DRIFT.to_owned()));

    let restarted = CoreTrustBook::new(
        Arc::new(Judge::default()),
        rig.record(),
        Arc::clone(&rig.audit),
        clock,
    );
    let pinned = approval_entry(
        "trust.agents.remote",
        &json!({
            "root": {"mechanism": "jws_issuer_key", "key": key_info(&key(1))},
            "fingerprint": digest_text(&d(7)),
        }),
    )
    .expect("an approval");
    restarted
        .admit("agents", vec![("remote".to_owned(), pinned)])
        .await
        .expect("admitted");
    assert_eq!(
        restarted.serves(&who, "remote", None),
        DISTRUST_QUARANTINED,
        "the quarantine is durable"
    );
    restarted
        .sight(&who, "remote", Some(d(8)), &[])
        .await
        .expect("sighted again");
    restarted
        .release("agents", "remote")
        .await
        .expect("the operator clears the quarantine");
    assert_eq!(restarted.serves(&who, "remote", None), DISTRUST_NONE);
}

#[tokio::test]
async fn due_lists_the_unsighted_counterparties() {
    let rig = Rig::new().await;
    let book = rig.book().await;
    let who = plane();
    let mut due = book.due(&who, NOW_MS / 1_000);
    due.sort();
    assert_eq!(
        due,
        vec![Box::<str>::from("plain"), Box::<str>::from("remote")]
    );
    book.sight(&who, "remote", Some(d(1)), &[])
        .await
        .expect("a sighting");
    assert_eq!(
        book.due(&who, NOW_MS / 1_000),
        vec![Box::<str>::from("plain")]
    );
    assert!(book
        .due(
            &Caller {
                name: "unknown",
                ..plane()
            },
            0
        )
        .is_empty());
    assert_eq!(
        book.serves(&who, "plain", None),
        DISTRUST_UNSIGHTED,
        "a counterparty with no pin and no sighting has nothing to judge by"
    );
}

#[tokio::test]
async fn verify_answers_todays_verdicts_against_the_configured_root() {
    let rig = Rig::new().await;
    let book = rig.book().await;
    let who = plane();
    let eddsa = json!({"alg": "EdDSA", "kid": "k1"});
    let mut named = String::new();

    let good = json!([signature(&key(1), &eddsa, PAYLOAD)]).to_string();
    assert_eq!(
        book.verify(&who, "remote", PAYLOAD, good.as_bytes(), &mut named),
        SIGNED_VERIFIED
    );
    let other = json!([signature(&key(2), &eddsa, PAYLOAD)]).to_string();
    assert_eq!(
        book.verify(&who, "remote", PAYLOAD, other.as_bytes(), &mut named),
        SIGNED_NOT_BY_ROOT
    );
    assert_eq!(
        book.verify(&who, "remote", PAYLOAD, b"", &mut named),
        SIGNED_NONE
    );
    let es = json!([signature(&key(1), &json!({"alg": "ES256"}), PAYLOAD)]).to_string();
    assert_eq!(
        book.verify(&who, "remote", PAYLOAD, es.as_bytes(), &mut named),
        SIGNED_ALGORITHM
    );
    assert_eq!(named, "ES256", "the other algorithm is named");

    let mut named = String::new();
    assert_eq!(
        book.verify(&who, "plain", PAYLOAD, good.as_bytes(), &mut named),
        SIGNED_MALFORMED_ROOT
    );
    assert!(rig
        .audit
        .actions()
        .contains(&AUDIT_TRUST_ROOT_MISSING.to_owned()));
    assert!(rig.audit.actions().contains(&AUDIT_TRUST_VERIFY.to_owned()));
}

#[test]
fn an_approval_value_is_read_strictly() {
    let entry = approval_entry(
        "trust.agents.remote",
        &json!({
            "root": {"mechanism": "jws_issuer_key", "key": key_info(&key(1))},
            "fingerprint": "sha256:00",
            "items": {"a": digest_text(&d(0xAB)), "blank": ""},
        }),
    )
    .expect("an approval");
    let pin = entry.pin.expect("a root pin");
    assert!(pin.root);
    assert_eq!(pin.mechanism, "jws_issuer_key");
    assert_eq!(pin.key.as_deref(), Some(key_info(&key(1)).as_str()));
    assert_eq!(entry.approved.len(), 1, "a blank digest approves nothing");
    assert_eq!(
        entry.approved.get("a").map(String::as_str),
        Some(digest_text(&d(0xAB)).as_str())
    );

    assert!(approval_entry("t", &json!({"tools": {}})).is_err());
    assert!(approval_entry("t", &json!({"items": {"a": "md5:00"}})).is_err());
    assert!(approval_entry("t", &json!({"root": {"mechanism": "x"}})).is_err());
    assert!(approval_entry("t", &json!("text")).is_err());
    assert_eq!(digest_of(&digest_text(&d(3))), Some(d(3)));
    assert_eq!(digest_of("sha256:zz"), None);
}

/// QE-BOOT-KEYCHECK's off-curve key (`plugin-loader` `OFF_CURVE_PUBLIC_KEY_HEX`): `y = 2`, sign bit clear, canonical and
/// not small-order, but no point on edwards25519 has it. Here as the RFC 8410 SubjectPublicKeyInfo a root key is.
fn off_curve_key_info() -> String {
    let mut raw = [0u8; 32];
    raw[0] = 2;
    STANDARD.encode([&KEY_INFO_HEAD[..], &raw[..]].concat())
}

fn root_approval(key: &str) -> Result<TrustEntry, String> {
    approval_entry(
        "trust.agents.remote",
        &json!({"root": {"mechanism": "jws_issuer_key", "key": key}}),
    )
}

const NOT_A_ROOT_KEY: &str =
    "`trust.agents.remote.root.key` is not an Ed25519 public key (RFC 8410 \
                              SubjectPublicKeyInfo, standard base64), which `root.mechanism: \
                              jws_issuer_key` verifies signatures with";

/// DES-QE-PLANE-ROOT r2: a TRUST_APPROVAL root whose key is no point on the curve is refused where the approval
/// loads (boot, `--validate`, reload, admin apply all read it through `approval_entry`), not first at TRUST_VERIFY.
#[test]
fn approval_root_off_curve_key_is_refused() {
    assert_eq!(
        root_approval(&off_curve_key_info()).expect_err("an off-curve root key"),
        NOT_A_ROOT_KEY
    );
}

/// DES-QE-PLANE-ROOT r2: anything the one decoder (`signed::root_key`) cannot read is refused at load with the same
/// text: not base64, a SubjectPublicKeyInfo that is not Ed25519's, a key one byte short.
#[test]
fn approval_root_malformed_base64_or_wrong_spki_head_is_refused() {
    let wrong_head = STANDARD.encode([0u8; 44]);
    let short =
        STANDARD.encode([&KEY_INFO_HEAD[..], &key(1).verifying_key().to_bytes()[..31]].concat());
    for bad in ["not base64!", wrong_head.as_str(), short.as_str()] {
        assert_eq!(
            root_approval(bad).expect_err("not an Ed25519 root key"),
            NOT_A_ROOT_KEY,
            "{bad}"
        );
    }
}

/// DES-QE-PLANE-ROOT r2: a valid root key still admits, and TRUST_VERIFY under it still verifies.
#[tokio::test]
async fn approval_root_valid_key_admits_and_verifies() {
    let rig = Rig::new().await;
    let entry = root_approval(&key_info(&key(1))).expect("a valid root key");
    let book = CoreTrustBook::new(
        Arc::new(Judge::default()),
        rig.record(),
        Arc::clone(&rig.audit),
        clock,
    );
    book.admit("agents", vec![("remote".to_owned(), entry)])
        .await
        .expect("admitted");
    let good = json!([signature(&key(1), &json!({"alg": "EdDSA"}), PAYLOAD)]).to_string();
    let mut named = String::new();
    assert_eq!(
        book.verify(&plane(), "remote", PAYLOAD, good.as_bytes(), &mut named),
        SIGNED_VERIFIED
    );
}

/// DES-QE-PLANE-ROOT r2: an approval with a fingerprint and no root is unchanged: its pin is the fingerprint pin.
#[test]
fn approval_fingerprint_only_is_unchanged() {
    let entry = approval_entry(
        "trust.agents.remote",
        &json!({"fingerprint": digest_text(&d(7))}),
    )
    .expect("a fingerprint approval");
    let pin = entry.pin.expect("the fingerprint pin");
    assert_eq!(pin.mechanism, "fingerprint");
    assert!(!pin.root);
    assert_eq!(pin.key, None);
    assert_eq!(pin.fingerprint, Some(digest_text(&d(7))));
}

/// TRUST_VERIFY answers exactly what today's `trust.verify` body (`trust::signed`) answers, verdict and name, over
/// its corpus.
#[tokio::test]
async fn verify_is_todays_trust_verify_body() {
    let rig = Rig::new().await;
    let book = rig.book().await;
    let who = plane();
    let eddsa = json!({"alg": "EdDSA"});
    let good = signature(&key(1), &eddsa, PAYLOAD);
    let tampered = {
        let mut sig = good.clone();
        let mut raw = URL_SAFE_NO_PAD
            .decode(
                sig.get("signature")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default(),
            )
            .unwrap_or_default();
        if let Some(b) = raw.get_mut(10) {
            *b ^= 1;
        }
        sig.as_object_mut().expect("a signature object").insert(
            &"signature",
            Value::from(URL_SAFE_NO_PAD.encode(raw).as_str()),
        );
        sig
    };
    let corpus: Vec<(&[u8], Value)> = vec![
        (PAYLOAD, json!([good])),
        (PAYLOAD, json!([tampered])),
        (
            br#"{"name":"peer","version":"2"}"#.as_slice(),
            json!([good]),
        ),
        (PAYLOAD, json!([signature(&key(2), &eddsa, PAYLOAD)])),
        (PAYLOAD, json!([])),
        (PAYLOAD, json!(vec![good.clone(); 9])),
        (PAYLOAD, json!([{"protected": "!!", "signature": "AA"}])),
        (PAYLOAD, json!([{"signature": "AA"}])),
        (
            PAYLOAD,
            json!([signature(&key(1), &json!({"alg": "RS256"}), PAYLOAD)]),
        ),
        (
            PAYLOAD,
            json!([signature(
                &key(1),
                &json!({"alg": "EdDSA", "crit": ["b64"]}),
                PAYLOAD
            )]),
        ),
        (
            PAYLOAD,
            json!([signature(
                &key(1),
                &json!({"alg": "EdDSA", "crit": 3}),
                PAYLOAD
            )]),
        ),
        (
            PAYLOAD,
            json!([{"protected": URL_SAFE_NO_PAD.encode(eddsa.to_string()), "signature": "AAAA"}]),
        ),
        (PAYLOAD, json!({"not": "an array"})),
    ];
    let root = super::super::signed::root_key(&key_info(&key(1))).expect("the root");
    for (payload, sigs) in corpus {
        let today = super::super::signed::verify(payload, &sigs, &root)
            .err()
            .unwrap_or_else(|| (u64::from(SIGNED_VERIFIED), String::new()));
        let mut named = String::new();
        let now = book.verify(
            &who,
            "remote",
            payload,
            sigs.to_string().as_bytes(),
            &mut named,
        );
        assert_eq!((u64::from(now), named), today, "{sigs}");
    }
    let mut named = String::new();
    assert_eq!(
        book.verify(&who, "remote", PAYLOAD, b"", &mut named),
        SIGNED_NONE,
        "no signatures is today's null document"
    );
}

/// LEDGER S-C9 (PROOF-059): the native instance admission, where a plane instance's counterparty pins are
/// admitted and the operator's approvals of them replayed ([`CoreTrustBook::admit`], the successor of the old
/// driver's `prepare_admission` over `InstanceDecl`). A reload that is dropped, rejected or refused keeps the live
/// approval; one that commits keeps an approval only for the same pin and asks a new one for a new pin; and a
/// decision made while a reload reads its rows is never undone by the older rows it read.
mod instance_admission {
    use std::sync::atomic::{AtomicBool, Ordering};

    use busbar_contract::persistence::{
        BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Failure, Page,
        PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
    };
    use tokio::sync::Notify;

    use super::*;
    use crate::real_store::memory_backend::MemoryBackend;

    const INSTANCE: &str = "agents";
    const PARTY: &str = "remote";

    /// Where an admission's read of the durable record stops: once a page of rows has been read, held until the
    /// test lets it go (so what it read is older than anything decided meanwhile), or refused.
    #[derive(Default)]
    struct Gate {
        hold: AtomicBool,
        refuse: AtomicBool,
        reached: Notify,
        go: Notify,
    }

    /// The store's backend, with a read of the record's rows behind a [`Gate`].
    struct Gated {
        inner: MemoryBackend,
        gate: Arc<Gate>,
    }

    impl PersistenceBackend for Gated {
        fn info(&self) -> BackendInfo {
            self.inner.info()
        }
        fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
            self.inner.read(request)
        }
        fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
            Box::pin(async move {
                if self.gate.refuse.swap(false, Ordering::SeqCst) {
                    return Err(Failure::Unavailable);
                }
                let page = self.inner.scan(request).await;
                if self.gate.hold.swap(false, Ordering::SeqCst) {
                    self.gate.reached.notify_one();
                    self.gate.go.notified().await;
                }
                page
            })
        }
        fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
            self.inner.commit(candidate, key)
        }
        fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
            self.inner.clock(dataset)
        }
    }

    /// A rig over a store whose record reads pass the returned [`Gate`].
    async fn gated_rig() -> (Rig, Arc<Gate>) {
        let gate = Arc::new(Gate::default());
        let rig = Rig::over(Arc::new(Gated {
            inner: MemoryBackend::default(),
            gate: Arc::clone(&gate),
        }))
        .await;
        (rig, gate)
    }

    /// The instance's one counterparty, pinned to the authenticity root `key(seed)`.
    fn pinned(seed: u8) -> Vec<(String, TrustEntry)> {
        let entry = approval_entry(
            "trust.agents.remote",
            &json!({"root": {"mechanism": "jws_issuer_key", "key": key_info(&key(seed))}}),
        )
        .expect("a root approval");
        vec![(PARTY.to_owned(), entry)]
    }

    /// A process's plain book over the rig's store, admitted under `key(seed)`'s pin.
    async fn plain(rig: &Rig, seed: u8) -> CoreTrustBook {
        let book = CoreTrustBook::new(
            Arc::new(Judge::default()),
            rig.record(),
            Arc::clone(&rig.audit),
            clock,
        );
        book.admit(INSTANCE, pinned(seed)).await.expect("admitted");
        book
    }

    /// A book admitted under `key(1)`'s pin whose counterparty the operator approved at its sighted catalogue.
    async fn approved(rig: &Rig) -> CoreTrustBook {
        let book = plain(rig, 1).await;
        book.sight(&plane(), PARTY, Some(d(7)), &[])
            .await
            .expect("a sighting");
        book.approve(INSTANCE, PARTY, "", d(7))
            .await
            .expect("the operator approves the sighted catalogue");
        assert_eq!(book.serves(&plane(), PARTY, None), DISTRUST_NONE);
        book
    }

    #[tokio::test]
    async fn a_dropped_reload_keeps_the_live_approval() {
        let (rig, gate) = gated_rig().await;
        let book = approved(&rig).await;
        let before = book.judge().rows();
        gate.hold.store(true, Ordering::SeqCst);
        let mut reload = Box::pin(book.admit(INSTANCE, pinned(2)));
        tokio::select! {
            biased;
            _ = &mut reload => panic!("the reload is held at its durable read"),
            () = gate.reached.notified() => {}
        }
        drop(reload);
        assert_eq!(book.judge().rows(), before);
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NONE,
            "a reload dropped before it commits changes nothing"
        );
    }

    #[tokio::test]
    async fn a_rejected_reload_keeps_the_live_approval() {
        let (rig, _gate) = gated_rig().await;
        let book = approved(&rig).await;
        let before = book.judge().rows();
        let error = approval_entry(
            "trust.agents.remote",
            &json!({
                "root": {"mechanism": "jws_issuer_key", "key": key_info(&key(2))},
                "items": {"search": "md5:00"},
            }),
        )
        .expect_err("a digest in another form is refused where the approval loads");
        assert!(
            error.contains("must be `sha256:` and 64 hex digits"),
            "{error}"
        );
        assert_eq!(book.judge().rows(), before);
        assert_eq!(book.serves(&plane(), PARTY, None), DISTRUST_NONE);
    }

    #[tokio::test]
    async fn a_reload_refused_at_its_durable_read_keeps_the_live_approval() {
        let (rig, gate) = gated_rig().await;
        let book = approved(&rig).await;
        let before = book.judge().rows();
        gate.refuse.store(true, Ordering::SeqCst);
        assert_eq!(
            book.admit(INSTANCE, pinned(2)).await,
            Err(RecordsDenied::Unavailable),
            "a reload that cannot read its decisions is refused"
        );
        assert_eq!(book.judge().rows(), before);
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NONE,
            "the refused reload's new pin never replaced the approved one"
        );
    }

    #[tokio::test]
    async fn a_committed_reload_keeps_a_same_pin_approval_and_asks_a_new_one_for_a_new_pin() {
        let (rig, _gate) = gated_rig().await;
        let book = approved(&rig).await;
        let before = book.judge().rows();
        book.admit(INSTANCE, pinned(1))
            .await
            .expect("the same pin admits");
        assert_eq!(book.judge().rows(), before);
        assert_eq!(book.serves(&plane(), PARTY, None), DISTRUST_NONE);

        book.admit(INSTANCE, pinned(2))
            .await
            .expect("a new pin admits");
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_UNSIGHTED,
            "an approval never rides a new pin"
        );
        let rows = book.judge().rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].approved, None);
        assert_eq!(rows[0].seen, None);
        assert_eq!(
            plain(&rig, 2).await.serves(&plane(), PARTY, None),
            DISTRUST_UNSIGHTED,
            "nor does a restart under the new pin replay the old pin's approval"
        );

        book.sight(&plane(), PARTY, Some(d(8)), &[])
            .await
            .expect("a sighting under the new pin");
        book.approve(INSTANCE, PARTY, "", d(8))
            .await
            .expect("the operator approves the new pin");
        assert_eq!(book.serves(&plane(), PARTY, None), DISTRUST_NONE);
    }

    #[tokio::test]
    async fn a_decision_made_while_a_reload_reads_its_rows_is_not_undone_by_them() {
        let (rig, gate) = gated_rig().await;
        let book = approved(&rig).await;
        gate.hold.store(true, Ordering::SeqCst);
        let reload = book.admit(INSTANCE, pinned(1));
        let revoke = async {
            gate.reached.notified().await;
            book.revoke(INSTANCE, PARTY, "")
                .await
                .expect("the operator revokes while the reload reads");
            gate.go.notify_one();
        };
        let (admitted, ()) = tokio::join!(reload, revoke);
        admitted.expect("the reload admits");
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NOT_APPROVED,
            "the revocation stands: the approval row the reload read before it is older"
        );
        assert_eq!(
            plain(&rig, 1).await.serves(&plane(), PARTY, None),
            DISTRUST_NOT_APPROVED,
            "a restart reads the same revocation"
        );

        let replica = plain(&rig, 1).await;
        replica
            .sight(&plane(), PARTY, Some(d(7)), &[])
            .await
            .expect("the other replica sights");
        replica
            .approve(INSTANCE, PARTY, "", d(7))
            .await
            .expect("the other replica's operator approves");
        book.admit(INSTANCE, pinned(1))
            .await
            .expect("the reload admits");
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NONE,
            "a reload still reads what another replica decided before it read"
        );
    }

    /// TRUST-RELOAD-STAGE: a reload staged in full (its rows read, a new pin and a new item approval in it) and
    /// then refused at a later step is dropped uncommitted: the book is exactly as it was.
    #[tokio::test]
    async fn a_reload_staged_then_refused_leaves_the_book_as_it_was() {
        let (rig, _gate) = gated_rig().await;
        let book = approved(&rig).await;
        let before = book.judge().rows();
        let mut entries = pinned(2);
        entries[0]
            .1
            .approved
            .insert("search".to_owned(), digest_text(&d(9)));
        let staged = StagedTrust::default();
        staged.stage(book.stage(INSTANCE, entries).await.expect("staged"));
        drop(staged);
        assert_eq!(book.judge().rows(), before);
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NONE,
            "a refused reload's new pin never replaced the approved one"
        );
    }

    /// TRUST-RELOAD-STAGE: a revoke made after a reload was staged and before it is published stands at its
    /// publication (revoke wins), and the staged set commits once.
    #[tokio::test]
    async fn a_revoke_made_before_a_staged_reload_is_published_stands() {
        let (rig, _gate) = gated_rig().await;
        let book = approved(&rig).await;
        let staged = StagedTrust::default();
        staged.stage(book.stage(INSTANCE, pinned(1)).await.expect("staged"));
        book.revoke(INSTANCE, PARTY, "")
            .await
            .expect("the operator revokes while the reload waits for publication");
        staged.commit();
        assert_eq!(
            book.serves(&plane(), PARTY, None),
            DISTRUST_NOT_APPROVED,
            "the revocation stands: the approval row the staged reload read is older"
        );
        let after = book.judge().rows();
        staged.commit();
        assert_eq!(
            book.judge().rows(),
            after,
            "a second commit commits nothing"
        );
    }
}

#[tokio::test]
async fn due_member_reads_one_counterparty_by_the_same_rule() {
    let rig = Rig::new().await;
    let book = rig.book().await;
    let who = plane();
    assert!(book.due_member(&who, "remote"), "never sighted: due");
    assert!(book.due_member(&who, "plain"));
    assert!(!book.due_member(&who, "nobody"), "no entry: never due");
    book.sight(&who, "remote", Some(d(1)), &[])
        .await
        .expect("a sighting");
    assert!(!book.due_member(&who, "remote"), "just sighted: not due");
    assert!(book.due_member(&who, "plain"), "the other is unchanged");
}
