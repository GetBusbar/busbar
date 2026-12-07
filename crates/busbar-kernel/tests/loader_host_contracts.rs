// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
// Actual KernelServices controls relocated from the deleted conformance Host simulator.
// Futures over the serving App's credential custody graph prove Send through more than the
// default 128 auto-trait steps (see busbar-kernel's lib.rs); the graph is acyclic.
#![recursion_limit = "256"]
use busbar_contract::ids::RecordSchemaId;
use busbar_contract::kinds::codes::{KindCode, Outcome};
use busbar_contract::kinds::RecordBytes;
use busbar_contract::plane::codes::RecordChain;
use busbar_contract::plane::codes::CHAIN_LENGTH_PREFIXED;
use busbar_contract::services::{chain_key, Caller, Later, Ran, RecordsList, Stored};
use busbar_kernel::host_services::{InstanceFacts, KernelServices as Host, OffloadWorkers};
use busbar_kernel::persistence;
use std::sync::{mpsc, Arc};
use std::time::Duration;
const NOT_ADMITTED: &str = "the instance is not admitted";
const NOT_A_KIND: &str = "not a record kind the instance declared";
const CHAIN_READ_WHOLE: &str = "a chained record kind is read whole, through records.list";
#[path = "../src/tests/real_store.rs"]
mod real_store;
async fn admitted() -> Host {
    admitted_over(real_store::core().await).await
}
async fn admitted_over(store: Arc<persistence::facade::CoreStore>) -> Host {
    let mut h = Host::new().with_workers(Arc::new(OffloadWorkers::new(
        tokio::runtime::Handle::current(),
        1024,
    )));
    h = h.with_persistence(store);
    h.admit(
        &"plane".into(),
        InstanceFacts {
            record_kinds: vec![RecordSchemaId::new("tasks"), RecordSchemaId::new("journal")],
            record_chains: vec![RecordChain {
                kind: 1,
                framing: CHAIN_LENGTH_PREFIXED,
                flags: 0,
                _reserved: 0,
            }],
            ..InstanceFacts::default()
        },
    )
    .await
    .expect("actual host admits the declared instance");
    h
}
fn keep(h: &Host, kind: u32, key: &[u8], value: &[u8]) {
    let (tx, rx) = mpsc::channel();
    h.record_write(
        &caller("plane"),
        if kind == 0 { "tasks" } else { "journal" },
        std::sync::Arc::<[u8]>::from(key.to_vec()),
        RecordBytes::new(value.to_vec()).unwrap(),
        Box::new(move |r| {
            tx.send(r).unwrap();
        }),
    )
    .expect("write admitted");
    assert!(
        h.drain(Duration::from_secs(5)),
        "actual host drains the write"
    );
    rx.recv_timeout(Duration::from_secs(5))
        .unwrap()
        .expect("actual store accepts the write");
}
fn caller(instance: &str) -> Caller {
    Caller::for_test(Arc::from(instance), KindCode::Plane)
}

fn later() -> (Later, mpsc::Receiver<Stored>) {
    let (tx, rx) = mpsc::channel();
    (
        Box::new(move |s| {
            let _ = tx.send(s);
        }),
        rx,
    )
}

fn answer(r: Ran, rx: &mpsc::Receiver<Stored>) -> Stored {
    match r {
        Ran::Now(s) => s,
        Ran::Later => rx
            .recv_timeout(Duration::from_secs(10))
            .expect("a pended service answers"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_refuse_an_instance_the_host_never_admitted() {
    let h = admitted().await;
    let c = caller("never-admitted");
    let (l, rx) = later();
    let s = answer(h.records_get(&c, "tasks", b"k", l), &rx);
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, NOT_ADMITTED),
        "get: {s:?}"
    );
    let (l, rx) = later();
    let list = RecordsList {
        kind: "tasks".into(),
        prefix: Vec::new(),
        after: None,
        limit: 0,
    };
    let s = answer(h.records_list(&c, list, l), &rx);
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, NOT_ADMITTED),
        "list: {s:?}"
    );
}

/// 1.6.0 "Host services refuse oversize plugin arguments": a record key or list prefix over the
/// 1024-byte key cap is refused at the service's entry (before admission is even asked), and one
/// exactly at the cap passes the size check (it reaches the admission refusal instead).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_key_or_list_prefix_over_the_key_cap_is_refused_at_the_service_entry() {
    use busbar_kernel::host_services::{KEY_TOO_LARGE, MAX_GUEST_KEY};
    assert_eq!(MAX_GUEST_KEY, 1024, "the documented key cap");
    let h = admitted().await;
    let c = caller("never-admitted");
    for len in [MAX_GUEST_KEY + 1, 4 * MAX_GUEST_KEY] {
        let (l, rx) = later();
        let s = answer(h.records_get(&c, "tasks", &vec![b'k'; len], l), &rx);
        assert_eq!(
            (s.outcome, s.error),
            (Outcome::Refused, KEY_TOO_LARGE),
            "get of a {len}-byte key: {s:?}"
        );
        let (l, rx) = later();
        let list = RecordsList {
            kind: "tasks".into(),
            prefix: vec![b'p'; len],
            after: None,
            limit: 0,
        };
        let s = answer(h.records_list(&c, list, l), &rx);
        assert_eq!(
            (s.outcome, s.error),
            (Outcome::Refused, KEY_TOO_LARGE),
            "list under a {len}-byte prefix: {s:?}"
        );
    }
    let (l, rx) = later();
    let s = answer(
        h.records_get(&c, "tasks", &vec![b'k'; MAX_GUEST_KEY], l),
        &rx,
    );
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, NOT_ADMITTED),
        "a key at the cap passes the size check and meets the admission refusal: {s:?}"
    );
}

fn get(h: &Host, c: &Caller, kind: &str, key: &str) -> Stored {
    let (l, rx) = later();
    answer(h.records_get(c, kind, key.as_bytes(), l), &rx)
}

fn list(h: &Host, kind: &str, prefix: &str, after: Option<&str>, limit: u32) -> Stored {
    let (l, rx) = later();
    let ask = RecordsList {
        kind: kind.into(),
        prefix: prefix.as_bytes().to_vec(),
        after: after.map(|a| a.as_bytes().to_vec()),
        limit,
    };
    answer(h.records_list(&caller("plane"), ask, l), &rx)
}

fn sight_item(h: &Host, caller: &Caller, counterparty: &str, item: &str, evidence: &str) -> Stored {
    let (later, rx) = later();
    answer(
        h.trust_sight_item(caller, counterparty, item, evidence, later),
        &rx,
    )
}

fn rows(s: &Stored) -> Vec<(String, String)> {
    let at = |sp: busbar_contract::records::size_limits::Span| {
        if sp.offset == busbar_contract::records::size_limits::SPAN_ABSENT {
            return String::new();
        }
        let (from, len) = (sp.offset as usize, sp.len as usize);
        String::from_utf8_lossy(&s.bytes[from..from + len]).into_owned()
    };
    s.spans
        .iter()
        .map(|sp| (at(sp.key), at(sp.value)))
        .collect()
}

fn row(k: &[u8], v: &str) -> (String, String) {
    (String::from_utf8_lossy(k).into_owned(), v.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_read_the_instances_own_writes() {
    use busbar_contract::services::codes::service::{ABSENT, FOUND};
    let h = admitted().await;
    let c = caller("plane");
    assert_eq!(get(&h, &c, "tasks", "t/1").value, ABSENT);
    let s = get(&h, &c, "secrets", "t/1");
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, NOT_A_KIND),
        "{s:?}"
    );
    let s = get(&h, &caller("another"), "tasks", "t/1");
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, NOT_ADMITTED),
        "{s:?}"
    );

    keep(&h, 0, b"t/2", b"two");
    keep(&h, 0, b"t/1", b"one");
    keep(&h, 0, b"u/1", b"else");
    let s = get(&h, &c, "tasks", "t/1");
    assert_eq!((s.outcome, s.value), (Outcome::Ready, FOUND), "{s:?}");
    assert_eq!(s.bytes, b"one");
    assert_eq!(rows(&s), [(String::new(), "one".to_string())]);
    assert_eq!(
        rows(&list(&h, "tasks", "t/", None, 0)),
        [row(b"t/1", "one"), row(b"t/2", "two")]
    );
    assert_eq!(
        rows(&list(&h, "tasks", "t/", Some("t/1"), 0)),
        [row(b"t/2", "two")]
    );
    assert_eq!(rows(&list(&h, "tasks", "", None, 1)), [row(b"t/1", "one")]);

    keep(&h, 0, b"t/1", b"");
    assert_eq!(get(&h, &c, "tasks", "t/1").value, ABSENT);
    assert_eq!(
        rows(&list(&h, "tasks", "t/", None, 0)),
        [row(b"t/2", "two")]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chained_kinds_writes_are_appended_to_their_chain_and_read_whole() {
    let store = real_store::core().await;
    let h = admitted_over(store.clone()).await;
    keep(&h, 1, b"task-a", b"first");
    keep(&h, 1, b"task-b", b"other");
    keep(&h, 1, b"task-a", b"second");

    let scoped_rows = persistence::scoped::ScopedStore::authorized(store, "plane", ["journal"])
        .expect("the fixture owns the admitted instance's journal scope");
    assert_eq!(
        scoped_rows
            .put(
                "journal",
                &chain_key(b"task-c", 1),
                busbar_contract::Secret::new(b"stray".to_vec())
            )
            .await
            .expect("the unrelated raw row is written in the actual Store"),
        persistence::scoped::Outcome::Applied,
    );
    let s = get(&h, &caller("plane"), "journal", "task-a");
    assert_eq!(
        (s.outcome, s.error),
        (Outcome::Refused, CHAIN_READ_WHOLE),
        "{s:?}"
    );
    assert_eq!(
        rows(&list(&h, "journal", "", None, 0)),
        [
            row(&chain_key(b"task-a", 1), "first"),
            row(&chain_key(b"task-a", 2), "second"),
            row(&chain_key(b"task-b", 1), "other"),
        ]
    );

    keep(&h, 1, b"task-a", b"");
    assert_eq!(
        rows(&list(&h, "journal", "", None, 0)),
        [row(&chain_key(b"task-b", 1), "other")]
    );
    keep(&h, 1, b"task-a", b"again");
    assert_eq!(
        rows(&list(&h, "journal", "task-a", None, 0)),
        [row(&chain_key(b"task-a", 1), "again")]
    );
}

async fn trust_host() -> Host {
    let h = Host::new();
    h.admit(
        &"plane".into(),
        InstanceFacts {
            trust: vec![(
                "fs".into(),
                busbar_kernel::trust::section::TrustEntry {
                    pin: None,
                    policy: busbar_kernel::trust::reverify::Policy {
                        ttl_ms: 0,
                        recovery_backoff_ms: 0,
                    },
                    approved: std::collections::BTreeMap::from([("read".into(), "one".into())]),
                },
            )],
            ..InstanceFacts::default()
        },
    )
    .await
    .expect("actual host admits explicit digest-bound item approval");
    h
}

// The item digests the trust tests sight and judge, in the only form a plane's TRUST_SERVES
// carries (IF §12.14, a 32-byte digest, kept as `sha256:<hex>`): `ONE` is the configured approval,
// `TWO` another digest of the same item.
const ONE: &str = "sha256:0101010101010101010101010101010101010101010101010101010101010101";
const TWO: &str = "sha256:0202020202020202020202020202020202020202020202020202020202020202";

/// [`trust_host`]'s instance as production runs it: trust custody (the decision record bound to a
/// Store, without which no plane is handed a trust book) and the host workers an item's drift
/// demotion is kept on. The configured approval of `read` is `ONE`.
async fn plane_trust_host() -> Host {
    let record = Arc::new(busbar_kernel::trust::DemotionRecord::default());
    record
        .set_store(real_store::core().await)
        .expect("a fresh record attaches");
    let h = Host::new()
        .with_workers(Arc::new(OffloadWorkers::new(
            tokio::runtime::Handle::current(),
            1024,
        )))
        .with_demotions(record, "");
    h.admit(
        &"plane".into(),
        InstanceFacts {
            trust: vec![(
                "fs".into(),
                busbar_kernel::trust::section::TrustEntry {
                    pin: None,
                    policy: busbar_kernel::trust::reverify::Policy {
                        ttl_ms: 0,
                        recovery_backoff_ms: 0,
                    },
                    approved: std::collections::BTreeMap::from([("read".into(), ONE.into())]),
                },
            )],
            ..InstanceFacts::default()
        },
    )
    .await
    .expect("actual host admits explicit digest-bound item approval");
    h
}

/// A native plane's caller as the port adapter builds it (IF §12.14): `name` is the configured
/// instance name every trust row keys off.
fn plane(name: &str) -> busbar_plugin_sdk::host_side::caller::Caller<'_> {
    busbar_plugin_sdk::host_side::caller::Caller {
        plugin: "plane",
        kind: busbar_plugin_sdk::types::KindCode::Plane,
        name,
        instance: 1,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now() + Duration::from_secs(30),
        stack: busbar_plugin_sdk::host_side::caller::CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
    }
}

/// TRUST_SERVES by instance `name` through the trust book the kernel hands a native plane
/// ([`Host::plane_trust_book`], the book the TRUST_SERVES intent runs on): `DISTRUST_NONE` or the
/// `DISTRUST_*` that refuses. `item` is (name, its offered `sha256:` digest, `None` = the last sighting).
fn serves(h: &Host, name: &str, party: &str, item: Option<(&str, Option<&str>)>) -> u32 {
    let digest =
        |text: &str| busbar_kernel::trust::plane_book::digest_of(text).expect("a sha256: digest");
    h.plane_trust_book()
        .expect("bound trust custody hands the plane a book")
        .serves(
            &plane(name),
            party,
            item.map(|(item, offered)| (item, offered.map(digest))),
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn configured_item_approval_is_bound_to_its_actual_digest() {
    use busbar_plugin_sdk::plane::{DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_UNKNOWN_ITEM};
    let h = plane_trust_host().await;
    let c = caller("plane");
    assert_eq!(
        serves(&h, "plane", "fs", Some(("read", Some(ONE)))),
        DISTRUST_NONE
    );
    assert_eq!(
        serves(&h, "plane", "fs", Some(("read", Some(TWO)))),
        DISTRUST_CHANGED
    );
    assert_eq!(
        serves(&h, "plane", "fs", Some(("unknown", None))),
        DISTRUST_UNKNOWN_ITEM
    );
    assert_eq!(
        sight_item(&h, &c, "fs", "read", ONE).outcome,
        Outcome::Ready
    );
    assert_eq!(
        serves(&h, "plane", "fs", Some(("read", Some(ONE)))),
        DISTRUST_NONE
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn item_sightings_refuse_wrong_owners_and_invalid_evidence_without_changing_approval() {
    use busbar_plugin_sdk::plane::DISTRUST_NONE;
    let h = plane_trust_host().await;
    let c = caller("plane");
    assert_eq!(
        sight_item(&h, &c, "fs", "read", ONE).outcome,
        Outcome::Ready
    );
    assert_eq!(
        serves(&h, "plane", "fs", Some(("read", None))),
        DISTRUST_NONE
    );
    for who in [caller("never-admitted"), caller("another-instance")] {
        let s = sight_item(&h, &who, "fs", "read", "");
        assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_ADMITTED));
    }
    for evidence in ["", " \t\n", "before\0after"] {
        assert_eq!(
            sight_item(&h, &c, "fs", "read", evidence).outcome,
            Outcome::Refused
        );
    }
    assert_eq!(
        sight_item(&h, &c, "unknown", "read", ONE).outcome,
        Outcome::Refused
    );
    assert_eq!(
        serves(&h, "plane", "fs", Some(("read", None))),
        DISTRUST_NONE
    );
    assert_eq!(
        sight_item(&h, &c, "unknown", "read", "").error,
        busbar_kernel::host_services::NOT_A_COUNTERPARTY
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trust_serves_item_less_answers_the_counterpartys_own_verdict() {
    use busbar_kernel::trust::{
        book::Ruling,
        reverify::Policy,
        section::{DeclaredPin, TrustEntry},
    };
    use busbar_plugin_sdk::plane::{
        DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_UNKNOWN, DISTRUST_UNKNOWN_ITEM,
    };
    let entry = || TrustEntry {
        pin: Some(DeclaredPin {
            mechanism: "fingerprint".into(),
            root: false,
            peer_key: false,
            key: None,
            fingerprint: Some("one".into()),
        }),
        policy: Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved: std::collections::BTreeMap::from([("tool".into(), "one".into())]),
    };
    // Trust custody, as production has (TRUST-ADMIN-PRODUCER-DESIGN r3 §6, condition A-C1).
    let record = Arc::new(busbar_kernel::trust::DemotionRecord::default());
    record
        .set_store(real_store::core().await)
        .expect("a fresh record attaches");
    let h = Host::new().with_demotions(record, "");
    h.admit(
        &"plane".into(),
        InstanceFacts {
            trust: vec![("agent".into(), entry()), ("pending".into(), entry())],
            ..InstanceFacts::default()
        },
    )
    .await
    .unwrap();
    h.trust_rule_by(
        "plane/agent",
        Ruling::Approve,
        busbar_kernel::trust::book::Reviewed::Unsighted,
        "op",
        None,
    )
    .await
    .result
    .expect("actual authority approves declared fingerprint");
    h.trust_rule_by(
        "plane/agent/tool",
        Ruling::Revoke,
        busbar_kernel::trust::book::Reviewed::Unsighted,
        "op",
        None,
    )
    .await
    .result
    .expect("actual authority revokes declared item");
    let verdict =
        |cp: &str, item: Option<&str>| serves(&h, "plane", cp, item.map(|item| (item, None)));
    assert_eq!(verdict("agent", None), DISTRUST_NONE);
    assert_eq!(verdict("agent", Some("tool")), DISTRUST_NOT_APPROVED);
    assert_eq!(verdict("agent", Some("other")), DISTRUST_UNKNOWN_ITEM);
    assert_eq!(verdict("pending", None), DISTRUST_NOT_APPROVED);
    assert_eq!(verdict("stranger", None), DISTRUST_UNKNOWN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sightings_never_rewrite_the_actual_configured_item_approval() {
    use busbar_plugin_sdk::plane::{DISTRUST_NONE, DISTRUST_NOT_APPROVED};
    let h = plane_trust_host().await;
    let c = caller("plane");
    for evidence in [ONE, ONE, TWO] {
        assert_eq!(
            sight_item(&h, &c, "fs", "read", evidence).outcome,
            Outcome::Ready
        );
        assert_eq!(
            sight_item(&h, &c, "fs", "draft", evidence).outcome,
            Outcome::Ready
        );
        let rows = h.trust_rows();
        let read = rows
            .iter()
            .find(|r| r.counterparty == "fs" && r.item.as_deref() == Some("read"))
            .expect("actual observed item row");
        assert_eq!(
            read.approved.as_deref(),
            Some(ONE),
            "a sighting carries no authority to rewrite configured approval"
        );
        assert_eq!(read.seen.as_deref(), Some(evidence));
        assert_eq!(
            serves(&h, "plane", "fs", Some(("draft", Some(evidence)))),
            DISTRUST_NOT_APPROVED,
            "observing a new item never grants it"
        );
    }
    assert_ne!(
        serves(&h, "plane", "fs", Some(("read", Some(TWO)))),
        DISTRUST_NONE,
        "changed evidence does not become its own approval"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counterparty_sightings_refuse_invalid_evidence_without_mutating_seen() {
    let h = trust_host().await;
    let c = caller("plane");
    let sight = |who: &Caller, cp: &str, evidence: &str| {
        let (l, rx) = later();
        answer(h.trust_sight(who, cp, evidence, l), &rx)
    };
    assert_eq!(sight(&c, "fs", "one").outcome, Outcome::Ready);
    for evidence in ["", " \t\n", "before\0after"] {
        assert_eq!(sight(&c, "fs", evidence).outcome, Outcome::Refused);
        let rows = h.trust_rows();
        let row = rows
            .iter()
            .find(|r| r.counterparty == "fs" && r.item.is_none())
            .unwrap();
        assert_eq!(
            row.seen.as_deref(),
            Some("one"),
            "invalid evidence changes no retained observation"
        );
    }
    let unadmitted = sight(&caller("unadmitted"), "fs", "");
    assert_eq!(
        (unadmitted.outcome, unadmitted.error),
        (Outcome::Refused, NOT_ADMITTED)
    );
    assert_eq!(
        sight(&c, "unknown", "").error,
        busbar_kernel::host_services::NOT_A_COUNTERPARTY
    );
    assert_eq!(
        sight(&c, "fs", "interior space").outcome,
        Outcome::Ready,
        "only blank and NUL are invalid; no extra digest grammar"
    );
}
