// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn the_composed_kernel_services_are_kept_for_the_driver() {
    let bootstrap = Services { kernel: None };
    assert!(
        bootstrap.kernel().is_none(),
        "bootstrap has no serving kernel"
    );
    let composed = Arc::new(KernelServices::new());
    let serving = Services::serving(Arc::clone(&composed));
    assert!(Arc::ptr_eq(&serving.kernel().expect("kept"), &composed));
    let other = Services::serving(Arc::new(KernelServices::new()));
    assert!(!Arc::ptr_eq(&other.kernel().expect("other"), &composed));
    assert!(Arc::ptr_eq(
        &serving.kernel().expect("still kept"),
        &composed
    ));
    assert!(
        bootstrap.kernel().is_none(),
        "construction grants bootstrap no authority"
    );
}

#[test]
fn admin_trust_binds_one_kernel() {
    let kernel = Arc::new(KernelServices::new());
    let services = Services::serving(Arc::clone(&kernel));
    let (decide, read) = admin_trust(&services);
    assert!(decide.as_ref().is_some_and(|k| Arc::ptr_eq(k, &kernel)));
    assert!(read.as_ref().is_some_and(|r| r.same_kernel(&kernel)));
    let (decide, read) = admin_trust(&Arc::new(Services { kernel: None }));
    assert!(decide.is_none() && read.is_none());
}

/// A signing key that answers the data, then its key id `kid`.
struct Signs;

impl SignKey for Signs {
    fn sign(&self, _: &str, data: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        out.extend_from_slice(data);
        out.extend_from_slice(b"kid");
        Some(data.len())
    }
}

/// Durable trust custody: a decision record bound to its own Store.
async fn bound_custody() -> Arc<busbar_kernel::trust::DemotionRecord> {
    let record = Arc::new(busbar_kernel::trust::DemotionRecord::default());
    record
        .set_store(crate::root::real_store::core().await)
        .expect("a fresh record attaches");
    record
}

fn blocking_pool() -> Arc<OffloadWorkers> {
    Arc::new(OffloadWorkers::new(
        tokio::runtime::Handle::current(),
        QUEUE_CAP,
    ))
}

/// The plane instance `owner`.
fn owner() -> Caller {
    Caller::for_test(
        Arc::from("owner"),
        busbar_contract::kinds::codes::KindCode::Plane,
    )
}

/// What `owner` declares: a signing domain and the counterparty `peer`, pinned by fingerprint.
fn owner_facts() -> busbar_kernel::host_services::InstanceFacts {
    use busbar_kernel::host_services::{InstanceFacts, Signing};
    use busbar_kernel::trust::reverify::Policy;
    use busbar_kernel::trust::section::{DeclaredPin, TrustEntry};
    InstanceFacts {
        signing: Some(Signing {
            domain: "cards".to_string(),
            kid_prefix: "k:".to_string(),
        }),
        trust: vec![(
            "peer".to_string(),
            TrustEntry {
                pin: Some(DeclaredPin {
                    mechanism: "fingerprint".into(),
                    root: false,
                    peer_key: false,
                    key: None,
                    fingerprint: Some("h1".into()),
                }),
                policy: Policy {
                    ttl_ms: 0,
                    recovery_backoff_ms: 0,
                },
                approved: Default::default(),
            },
        )],
        ..InstanceFacts::default()
    }
}

/// `owner` sights `peer` at `hash`: the answer, and whether it waited on a durable write.
async fn sighted(kernel: &KernelServices, hash: &str) -> (busbar_contract::services::Stored, bool) {
    use busbar_contract::services::Ran;
    let (sent, settled) = tokio::sync::oneshot::channel();
    match kernel.trust_sight(
        &owner(),
        "peer",
        hash,
        Box::new(move |stored| {
            let _ = sent.send(stored);
        }),
    ) {
        Ran::Now(stored) => (stored, false),
        Ran::Later => (settled.await.expect("the sighting settles"), true),
    }
}

/// `peer`'s verdict at `hash`, and whether it was written down before it was answered.
async fn verdict(kernel: &KernelServices, hash: &str) -> (u64, bool) {
    let (stored, written) = sighted(kernel, hash).await;
    (stored.value, written)
}

/// The operator approves `owner/peer` at what it was last sighted at.
async fn approve_peer(
    kernel: &KernelServices,
) -> Result<busbar_kernel::trust::book::KeyRow, busbar_kernel::host_services::TrustRefused> {
    use busbar_kernel::trust::book::{Reviewed, Ruling};
    let seen = kernel
        .trust_rows()
        .into_iter()
        .find(|row| row.key() == "owner/peer")
        .and_then(|row| row.seen);
    kernel
        .trust_rule_by(
            "owner/peer",
            Ruling::Approve,
            seen.as_deref().map_or(Reviewed::Unsighted, Reviewed::Seen),
            "op",
            None,
        )
        .await
        .result
}

/// THE CONSTRUCTED SERVICES SIGN AND WRITE TRUST CHANGES DOWN (cut-root TESTS.tsv:362, PROOF-093 F:93):
/// a trust drift is written down only by services that hold durable custody and the pool to write
/// with, each into its own custody, and services built from another source (with a signing key)
/// grant no signing authority to the services built before them.
#[tokio::test(flavor = "multi_thread")]
async fn constructed_services_sign_and_write_trust_changes_down() {
    use busbar_contract::abi::mechanism::call::Outcome;
    use busbar_contract::services::codes::service as svc;
    use busbar_kernel::host_services::{TrustRefused, NO_KEY, NO_WORKERS};

    // No custody: nothing can be decided, so nothing can drift, and a sighting writes nothing.
    let bare = Services::serving(Arc::new(KernelServices::new()));
    let bare = bare.kernel().expect("kept");
    bare.admit(&"owner".into(), owner_facts())
        .await
        .expect("admitted");
    assert_eq!(verdict(&bare, "h1").await, (svc::TRUST_NEW, false));
    assert!(
        matches!(approve_peer(&bare).await, Err(TrustRefused::Unavailable)),
        "a decision needs durable custody"
    );

    // Custody with no pool to write it down: the sighting is refused, never answered undurably.
    let unpooled = Services::serving(Arc::new(
        KernelServices::new().with_demotions(bound_custody().await, ""),
    ));
    let unpooled = unpooled.kernel().expect("kept");
    unpooled
        .admit(&"owner".into(), owner_facts())
        .await
        .expect("admitted");
    let (refused, written) = sighted(&unpooled, "h1").await;
    assert_eq!(
        (refused.outcome, refused.error, written),
        (Outcome::Refused, NO_WORKERS, false)
    );

    // The original services: durable custody and a pool, but no signing key.
    let original_custody = bound_custody().await;
    let original = Services::serving(Arc::new(
        KernelServices::new()
            .with_demotions(Arc::clone(&original_custody), "")
            .with_workers(blocking_pool()),
    ));
    let k = original.kernel().expect("kept");
    k.admit(&"owner".into(), owner_facts())
        .await
        .expect("admitted");
    let unsigned = k.sign(&owner(), b"data");
    assert_eq!(
        (unsigned.outcome, unsigned.error),
        (Outcome::Refused, NO_KEY)
    );

    // Complete services from another source: a signer, their own custody and a pool.
    let complete_custody = bound_custody().await;
    let complete = Services::serving(Arc::new(
        KernelServices::new()
            .with_signer(Arc::new(Signs))
            .with_demotions(Arc::clone(&complete_custody), "")
            .with_workers(blocking_pool()),
    ));
    let c = complete.kernel().expect("complete kernel");
    c.admit(&"owner".into(), owner_facts())
        .await
        .expect("complete admission");
    assert_eq!(verdict(&c, "h1").await, (svc::TRUST_NEW, false));
    approve_peer(&c).await.expect("complete approved");
    assert_eq!(verdict(&c, "h1").await, (svc::TRUST_SAME, false));
    assert_eq!(
        verdict(&c, "h2").await,
        (svc::TRUST_DRIFTED, true),
        "drift is written down"
    );
    let demoted = complete_custody
        .read()
        .await
        .expect("the custody store answers");
    assert_eq!(demoted.len(), 1, "one demotion row");
    assert_eq!(
        demoted[0].upstream,
        busbar_kernel::host_services::demotion_key("owner", "peer")
    );
    assert!(
        original_custody
            .read()
            .await
            .expect("the custody store answers")
            .is_empty(),
        "another source's drift is not written into the original's custody"
    );
    let signed = c.sign(&owner(), b"data");
    assert_eq!(
        (signed.outcome, signed.bytes.as_slice()),
        (Outcome::Ready, b"k:kiddata".as_slice())
    );
    assert_eq!(
        verdict(&c, "h1").await,
        (svc::TRUST_SAME, true),
        "the clearing is written first"
    );
    assert!(
        complete_custody
            .read()
            .await
            .expect("the custody store answers")
            .is_empty(),
        "cleared"
    );

    // The original is still the original, and still holds no signing authority.
    assert!(Arc::ptr_eq(&original.kernel().expect("original"), &k));
    let unsigned = k.sign(&owner(), b"data");
    assert_eq!(
        (unsigned.outcome, unsigned.error),
        (Outcome::Refused, NO_KEY),
        "another source cannot grant signing authority to the original"
    );

    // The original writes its own trust changes down, into its own custody.
    assert_eq!(verdict(&k, "h1").await, (svc::TRUST_NEW, false));
    approve_peer(&k).await.expect("original approved");
    assert_eq!(
        verdict(&k, "h2").await,
        (svc::TRUST_DRIFTED, true),
        "the original's drift is written down"
    );
    assert_eq!(
        original_custody
            .read()
            .await
            .expect("the custody store answers")
            .len(),
        1
    );
}
