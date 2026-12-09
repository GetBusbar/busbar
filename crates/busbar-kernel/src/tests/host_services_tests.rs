// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::persistence::{
    facade::CoreStore,
    host_records::tests::{attach as native_attach, Backend as NativeBackend},
    scoped::{Outcome as RecordOutcome, ScopedStore},
};
use futures::FutureExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn ready<T>(future: impl std::future::Future<Output = T>) -> T {
    future
        .now_or_never()
        .expect("the native in-memory fixture finishes in one poll")
}
trait TestAdmission {
    fn admit_sync(&self, instance: &str, facts: InstanceFacts) -> Result<(), AdmitRefused>;
}
impl TestAdmission for KernelServices {
    fn admit_sync(&self, instance: &str, facts: InstanceFacts) -> Result<(), AdmitRefused> {
        ready(self.admit(&instance.into(), facts))
    }
}

use super::*;

fn recorder() -> (Arc<Mutex<Option<Stored>>>, Later) {
    let slot = Arc::new(Mutex::new(None));
    let mine = Arc::clone(&slot);
    (
        slot,
        Box::new(move |s| {
            *mine.lock().unwrap() = Some(s);
        }),
    )
}

/// The clock a plane reads is the host table's `now`/`mono` (the plane's `Host::now` and
/// `Host::mono`, the clock WAKE_AT and the port driver read): it reads wall time and a monotonic
/// origin.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn the_clock_reads_wall_time_and_a_monotonic_origin() {
    use busbar_plugin_sdk::host_side::host_vt::vt;
    let (a_wall, a_mono) = (vt::now(), vt::mono());
    let b_mono = vt::mono();
    assert!(a_wall > 1_600_000_000_000_000_000);
    assert!(b_mono >= a_mono);
}

use std::sync::atomic::AtomicU64;

use busbar_contract::kinds::codes::KindCode;
use busbar_contract::kinds::RecordBytes;

use crate::host_records::{WRITE_DROPPED, WRITE_FAILED};
use crate::trust::reverify::Policy;
use crate::trust::section::{DeclaredPin, TrustEntry};

struct Inline;

impl Offload for Inline {
    fn run(&self, job: Box<dyn FnOnce() + Send>) {
        job();
    }
    fn run_async(&self, job: AsyncJob) {
        ready(job);
    }
}

const KIND: RecordSchemaId = RecordSchemaId::new("approval");

const SECTION_KEY: &str = "tools";

pub(crate) fn caller(instance: &str) -> Caller {
    Caller::for_test(Arc::from(instance), KindCode::Plane)
}

struct Rig {
    s: KernelServices,
    store: Arc<CoreStore>,
    backend: Arc<NativeBackend>,
    clock: Arc<AtomicU64>,
}

fn rig() -> Rig {
    let backend = Arc::new(NativeBackend::default());
    let now = crate::store::now();
    backend.now.store(now, Ordering::SeqCst);
    let store = Arc::new(ready(native_attach(Arc::clone(&backend))));
    let clock = Arc::new(AtomicU64::new(now * 1000));
    let c = Arc::clone(&clock);
    let mut s = KernelServices::new()
        .with_workers(Arc::new(Inline))
        .with_demotions(demotions(&store), SECTION_KEY)
        .with_wall_clock(Arc::new(move || c.load(Ordering::SeqCst)));
    s = s.with_persistence(Arc::clone(&store));
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            record_collections: Vec::new(),
            conditional_record_kinds: Vec::new(),
            signing: Some(Signing {
                domain: "dom".into(),
                kid_prefix: "p-".into(),
            }),
            trust: vec![(
                "cp".into(),
                TrustEntry {
                    pin: Some(DeclaredPin {
                        mechanism: "fingerprint".into(),
                        root: false,
                        peer_key: false,
                        key: None,
                        fingerprint: Some("fp".into()),
                    }),
                    policy: Policy {
                        ttl_ms: 100,
                        recovery_backoff_ms: 0,
                    },
                    approved: Default::default(),
                },
            )],
            scope_kinds: vec!["group".into(), "item".into()],
            record_chains: Vec::new(),
            record_retentions: Vec::new(),
            ticket_prefix: None,
        },
    )
    .unwrap();
    Rig {
        s,
        store,
        backend,
        clock,
    }
}

fn demotions(store: &Arc<CoreStore>) -> Arc<DemotionRecord> {
    let demotions = DemotionRecord::default();
    demotions.set_store(Arc::clone(store)).unwrap();
    Arc::new(demotions)
}

/// One write laid on the host's overlay as a caller lays it: its instance label and its bytes
/// shared.
fn queue(
    pending: &PendingRecords,
    instance: &str,
    kind: &'static str,
    key: &[u8],
    value: Vec<u8>,
) -> u64 {
    pending.enqueue(
        &Arc::from(instance),
        kind,
        &Arc::from(key),
        &Arc::new(RecordBytes::new(value).unwrap()),
    )
}

fn run(f: impl FnOnce(Later) -> Ran) -> Stored {
    let (slot, later) = recorder();
    match f(later) {
        Ran::Now(s) => s,
        Ran::Later => slot.lock().unwrap().take().expect("the later was answered"),
    }
}

fn attach_backend(
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Arc<CoreStore> {
    Arc::new(
        ready(CoreStore::attach(
            backend,
            crate::persistence::facade::WriterAuthority {
                writer_epoch: 2,
                writer: [4; 16],
                execution_epoch: 3,
            },
            crate::persistence::facade::Limits {
                pending_operations: 4096,
                conflict_retries: 2,
                scan_items: 16,
                scan_bytes: 8192,
            },
        ))
        .unwrap(),
    )
}
fn native_store() -> Arc<CoreStore> {
    Arc::new(ready(native_attach(Arc::new(NativeBackend::default()))))
}
fn native_rows(store: &Arc<CoreStore>, instance: &str) -> ScopedStore {
    ScopedStore::authorized(Arc::clone(store), instance, [KIND.as_str().to_string()]).unwrap()
}
fn put(into: &Arc<CoreStore>, key: &str, value: &str) {
    let rows = native_rows(into, "inst");
    let outcome = if value.is_empty() {
        ready(rows.delete(KIND.as_str(), key.as_bytes()))
    } else {
        ready(rows.put(
            KIND.as_str(),
            key.as_bytes(),
            busbar_contract::Secret::new(value.as_bytes().to_vec()),
        ))
    };
    assert_eq!(outcome.unwrap(), RecordOutcome::Applied);
}
fn stored(store: &Arc<CoreStore>, instance: &str, key: &[u8]) -> Option<Vec<u8>> {
    ready(native_rows(store, instance).get(KIND.as_str(), key))
        .unwrap()
        .map(|value| value.expose(&crate::seal::lend()).clone())
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_record_kind_the_instance_did_not_declare_is_refused() {
    let r = rig();
    let s = run(|l| r.s.records_get(&caller("inst"), "other", b"k", l));
    assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_A_KIND));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn records_get_reads_the_store_and_the_instances_own_queued_writes_first() {
    let r = rig();
    let me = caller("inst");
    put(&r.store, "k", "stored");
    let s = run(|l| r.s.records_get(&me, "approval", b"k", l));
    assert_eq!((s.value, s.bytes.as_slice()), (svc::FOUND, &b"stored"[..]));
    let seq = queue(r.s.pending(), "inst", "approval", b"k", b"mine".to_vec());
    let s = run(|l| r.s.records_get(&me, "approval", b"k", l));
    assert_eq!(s.bytes, b"mine");
    r.s.pending().acked("inst", "approval", b"k", seq);
    assert_eq!(
        run(|l| r.s.records_get(&me, "approval", b"k", l)).bytes,
        b"stored"
    );
    assert_eq!(
        run(|l| r.s.records_get(&me, "approval", b"absent", l)).value,
        svc::ABSENT
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn records_list_merges_queued_writes_in_key_order_after_the_cursor() {
    let r = rig();
    let me = caller("inst");
    put(&r.store, "a1", "s");
    put(&r.store, "a2", "s");
    put(&r.store, "b1", "s");
    queue(r.s.pending(), "inst", "approval", b"a2", b"r".to_vec());
    queue(r.s.pending(), "inst", "approval", b"a3", b"q".to_vec());
    let list = |after: Option<&str>, limit| {
        run(|l| {
            r.s.records_list(
                &me,
                RecordsList {
                    kind: "approval".into(),
                    prefix: b"a".to_vec(),
                    after: after.map(|a| a.as_bytes().to_vec()),
                    limit,
                },
                l,
            )
        })
    };
    let s = list(None, 0);
    assert_eq!(s.bytes, b"a1sa2ra3q");
    assert_eq!(s.spans.len(), 3);
    assert_eq!((s.spans[1].key.offset, s.spans[1].value.offset), (3, 5));
    assert_eq!(list(Some("a1"), 0).bytes, b"a2ra3q");
    assert_eq!(list(None, 1).bytes, b"a1s");
}

/// Aikido 1074606970: `records.list` reads the store only as far as its answer needs. A page of
/// one record over a namespace of many asks the store for the first page alone, never the whole
/// namespace copied in before `limit` is applied; and the answer is the one the whole read gave.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn records_list_reads_only_the_pages_its_answer_needs() {
    let r = rig();
    let me = caller("inst");
    // The rig's store answers two rows a page: twenty records are ten pages.
    for n in 0..20 {
        put(&r.store, &format!("k{n:02}"), "s");
    }
    let list = |after: Option<&str>, limit| {
        r.backend.scans.store(0, Ordering::SeqCst);
        let s = run(|l| {
            r.s.records_list(
                &me,
                RecordsList {
                    kind: "approval".into(),
                    prefix: Vec::new(),
                    after: after.map(|a| a.as_bytes().to_vec()),
                    limit,
                },
                l,
            )
        });
        (s.bytes.clone(), r.backend.scans.load(Ordering::SeqCst))
    };
    assert_eq!(
        list(None, 1),
        (b"k00s".to_vec(), 1),
        "one record is the first page, never all ten"
    );
    assert_eq!(list(None, 3), (b"k00sk01sk02s".to_vec(), 2));
    // Past a cursor the pages before it are walked, but none past the answer.
    assert_eq!(list(Some("k09"), 1), (b"k10s".to_vec(), 6));
    // A queued tombstone over a stored row is read past, and the answer is still `limit` long.
    queue(r.s.pending(), "inst", "approval", b"k00", Vec::new());
    assert_eq!(list(None, 1).0, b"k01s");
    // The whole namespace is still listed whole when that is what was asked.
    let (all, scans) = list(None, 0);
    assert_eq!(all.len(), 19 * 4);
    assert_eq!(scans, 10);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_queued_tombstone_hides_the_stored_record_from_get_and_list() {
    let r = rig();
    let me = caller("inst");
    put(&r.store, "a", "stored");
    put(&r.store, "b", "");
    queue(r.s.pending(), "inst", "approval", b"a", Vec::new());
    let all = RecordsList {
        kind: "approval".into(),
        prefix: Vec::new(),
        after: None,
        limit: 0,
    };
    for key in [&b"a"[..], &b"b"[..]] {
        let s = run(|l| r.s.records_get(&me, "approval", key, l));
        assert_eq!(s.value, svc::ABSENT, "{key:?}");
    }
    let s = run(|l| r.s.records_list(&me, all, l));
    assert!(s.bytes.is_empty() && s.spans.is_empty());
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn absent_default_demotion_owner_preserves_scoped_durability_without_claiming_legacy_rows() {
    let mut r = rig();
    r.s.demotions.as_mut().unwrap().default_instance = None;
    let record = Arc::clone(&r.s.demotions.as_ref().unwrap().record);
    ready(record.record("cp", "unowned legacy row", 1)).unwrap();
    let me = caller("inst");
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "fp", l)).value,
        svc::TRUST_NEW
    );
    ready(r.s.trust_rule_reviewed("inst/cp", crate::trust::book::Ruling::Approve)).unwrap();
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "moved", l)).value,
        svc::TRUST_DRIFTED
    );
    let rows = ready(record.list());
    assert!(rows
        .iter()
        .any(|row| row.upstream == demotion_key("inst", "cp")));
    assert!(rows.iter().any(|row| row.upstream == "cp"));
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "fp", l)).value,
        svc::TRUST_SAME
    );
    let rows = ready(record.list());
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].upstream, "cp",
        "no instance owns the unprefixed row"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn trust_sight_judges_from_the_admitted_entries_and_writes_the_demotion() {
    let r = rig();
    let me = caller("inst");
    let sight = |h: &str| run(|l| r.s.trust_sight(&me, "cp", h, l));

    assert_eq!(sight("moved").value, svc::TRUST_NEW);
    assert!(ready(r.s.demotions.as_ref().unwrap().record.list()).is_empty());
    assert_eq!(sight("fp").value, svc::TRUST_NEW);
    ready(r.s.trust_rule_reviewed("inst/cp", crate::trust::book::Ruling::Approve)).unwrap();
    assert_eq!(sight("fp").value, svc::TRUST_SAME, "approved");
    assert_eq!(sight("moved").value, svc::TRUST_DRIFTED);
    let demoted = ready(r.s.demotions.as_ref().unwrap().record.list());
    assert_eq!(demoted.len(), 1);
    assert_eq!(demoted[0].upstream, demotion_key("inst", "cp"));
    assert_eq!(sight("moved").value, svc::TRUST_QUARANTINED);
    assert_eq!(sight("fp").value, svc::TRUST_SAME);
    assert!(ready(r.s.demotions.as_ref().unwrap().record.list()).is_empty());
    let s = run(|l| r.s.trust_sight(&me, "nobody", "fp", l));
    assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_A_COUNTERPARTY));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn the_operators_trust_decisions_are_kept_and_replayed_at_a_restart() {
    use crate::trust::book::Ruling;
    let r = rig();
    let me = caller("inst");

    assert_eq!(r.s.trust_unreached(&me, "cp").value, svc::TRUST_NEW);
    ready(r.s.trust_rule_reviewed("inst/cp", Ruling::Approve)).unwrap();
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "moved", l)).value,
        svc::TRUST_DRIFTED
    );
    assert_eq!(r.s.trust_unreached(&me, "cp").value, svc::TRUST_QUARANTINED);
    let row = ready(r.s.trust_rule_reviewed("inst/cp", Ruling::Approve)).unwrap();
    assert_eq!(row.approved.as_deref(), Some("moved"));
    assert!(
        ready(r.s.demotions.as_ref().unwrap().record.list()).is_empty(),
        "the approval clears the demotion"
    );
    assert_eq!(r.s.trust_unreached(&me, "cp").value, svc::TRUST_SAME);
    let fresh = restarted(&r);
    fresh.admit_sync("inst", trusting(Some("fp"))).unwrap();
    assert_eq!(
        run(|l| fresh.trust_sight(&me, "cp", "moved", l)).value,
        svc::TRUST_SAME,
        "the kept approval, over the declared pin"
    );
    assert_eq!(
        ready(fresh.trust_rule_reviewed("inst/nobody", Ruling::Revoke)),
        Err(TrustRefused::NoSuchKey)
    );
    let s = fresh.trust_unreached(&caller("nowhere"), "cp");
    assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_ADMITTED));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_approval_outlives_a_restart_and_a_moved_counterparty_is_drift_not_a_first_sighting() {
    use crate::trust::book::Ruling;
    let r = rig();
    let me = caller("inst");
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "c1", l)).value,
        svc::TRUST_NEW,
        "a first sighting"
    );
    let row = ready(r.s.trust_rule_reviewed("inst/cp", Ruling::Approve)).unwrap();
    assert_eq!(row.approved.as_deref(), Some("c1"));
    let fresh = restarted(&r);
    fresh.admit_sync("inst", trusting(Some("fp"))).unwrap();
    assert_eq!(
        run(|l| fresh.trust_sight(&me, "cp", "c2", l)).value,
        svc::TRUST_DRIFTED,
        "the moved document is judged against the kept approval"
    );
    assert_eq!(
        fresh.trust_unreached(&me, "cp").value,
        svc::TRUST_QUARANTINED,
        "and held out of service until the operator rules"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_durable_demotion_is_replayed_at_admit() {
    let r = rig();
    let me = caller("inst");
    ready(r.s.trust_rule_reviewed("inst/cp", crate::trust::book::Ruling::Approve)).unwrap();
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "moved", l)).value,
        svc::TRUST_DRIFTED
    );

    let fresh = restarted(&r);
    fresh
        .admit_sync(
            "inst",
            InstanceFacts {
                trust: vec![(
                    "cp".into(),
                    TrustEntry {
                        pin: None,
                        policy: Policy {
                            ttl_ms: 0,
                            recovery_backoff_ms: 0,
                        },
                        approved: Default::default(),
                    },
                )],
                ..InstanceFacts::default()
            },
        )
        .unwrap();
    assert_eq!(
        run(|l| fresh.trust_sight(&me, "cp", "anything", l)).value,
        svc::TRUST_QUARANTINED
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn two_instances_of_one_plugin_have_distinct_registries() {
    let r = rig();

    r.s.admit_sync(
        "second",
        InstanceFacts {
            record_kinds: vec![RecordSchemaId::new("other")],
            conditional_record_kinds: Vec::new(),
            signing: Some(Signing {
                domain: "dom2".into(),
                kid_prefix: "q-".into(),
            }),
            trust: Vec::new(),
            scope_kinds: Vec::new(),
            record_chains: Vec::new(),
            record_collections: Vec::new(),
            record_retentions: Vec::new(),
            ticket_prefix: None,
        },
    )
    .unwrap();
    let (first, second) = (caller("inst"), caller("second"));
    assert_eq!(first.kind(), second.kind());
    assert!(!first.same_incarnation(&second));
    let s = run(|l| r.s.records_get(&second, "approval", b"k", l));
    assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_A_KIND));
    let s = run(|l| r.s.records_get(&first, "approval", b"k", l));
    assert_eq!((s.outcome, s.value), (Outcome::Ready, svc::ABSENT));
    let s = run(|l| r.s.trust_sight(&second, "cp", "fp", l));
    assert_eq!((s.outcome, s.error), (Outcome::Refused, NOT_A_COUNTERPARTY));

    r.s.admit_sync(
        "third",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    queue(r.s.pending(), "inst", "approval", b"k", b"mine".to_vec());
    let s = run(|l| r.s.records_get(&caller("third"), "approval", b"k", l));
    assert_eq!(s.value, svc::ABSENT);
}

/// TRUST_SERVES by instance `name` through the trust book the kernel hands a native plane
/// ([`KernelServices::plane_trust_book`], the book the TRUST_SERVES intent runs on).
fn plane_serves(s: &KernelServices, name: &str, party: &str, item: Option<&str>) -> u32 {
    let plane = busbar_plugin_sdk::host_side::caller::Caller {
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
    };
    s.plane_trust_book()
        .expect("bound trust custody hands the plane a book")
        .serves(&plane, party, item.map(|item| (item, None)))
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_items_drift_demotion_outlives_a_restart() {
    use crate::trust::book::Ruling;
    use busbar_plugin_sdk::plane::{DISTRUST_CHANGED, DISTRUST_NONE};
    let r = rig();
    let me = caller("inst");
    run(|l| r.s.trust_sight(&me, "cp", "fp", l));
    ready(r.s.trust_rule_reviewed("inst/cp", Ruling::Approve)).unwrap();
    run(|later| r.s.trust_sight_item(&me, "cp", "t", "d1", later));
    ready(r.s.trust_rule_reviewed("inst/cp/t", Ruling::Approve)).unwrap();
    let serves = |s: &KernelServices| plane_serves(s, "inst", "cp", Some("t"));
    assert_eq!(serves(&r.s), DISTRUST_NONE);
    run(|later| r.s.trust_sight_item(&me, "cp", "t", "d2", later));
    assert_eq!(serves(&r.s), DISTRUST_CHANGED);
    let fresh = restarted(&r);
    fresh.admit_sync("inst", trusting(Some("fp"))).unwrap();
    run(|l| fresh.trust_sight(&me, "cp", "fp", l));
    run(|later| fresh.trust_sight_item(&me, "cp", "t", "d1", later));
    assert_ne!(
        serves(&fresh),
        DISTRUST_NONE,
        "reverted after a restart, it stays refused"
    );
    ready(fresh.trust_rule_reviewed("inst/cp/t", Ruling::Approve)).unwrap();
    assert_eq!(serves(&fresh), DISTRUST_NONE, "re-approved");
}

fn restarted(r: &Rig) -> KernelServices {
    let demotions = r.s.demotions.as_ref().unwrap();
    let mut host = KernelServices::new()
        .with_demotions(
            Arc::clone(&demotions.record),
            demotions
                .default_instance
                .as_deref()
                .expect("fixture default owner"),
        )
        .with_workers(Arc::new(Inline));
    host = host.with_persistence(Arc::clone(&r.store));
    host
}

fn trusting(pin: Option<&str>) -> InstanceFacts {
    InstanceFacts {
        trust: vec![(
            "cp".into(),
            TrustEntry {
                pin: pin.map(|fp| DeclaredPin {
                    mechanism: "fingerprint".into(),
                    root: false,
                    peer_key: false,
                    key: None,
                    fingerprint: Some(fp.into()),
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

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_demotion_in_one_instance_is_never_replayed_into_another_with_the_same_counterparty() {
    let r = rig();
    ready(r.s.trust_rule_reviewed("inst/cp", crate::trust::book::Ruling::Approve)).unwrap();
    assert_eq!(
        run(|l| r.s.trust_sight(&caller("inst"), "cp", "moved", l)).value,
        svc::TRUST_DRIFTED
    );
    let fresh = restarted(&r);
    fresh.admit_sync("inst", trusting(None)).unwrap();
    fresh.admit_sync("second", trusting(None)).unwrap();
    assert_eq!(
        run(|l| fresh.trust_sight(&caller("inst"), "cp", "x", l)).value,
        svc::TRUST_QUARANTINED
    );
    assert_eq!(
        run(|l| fresh.trust_sight(&caller("second"), "cp", "x", l)).value,
        svc::TRUST_NEW
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_unprefixed_row_replays_into_the_default_instance_only_and_it_clears_it() {
    let r = rig();
    ready(
        r.s.demotions
            .as_ref()
            .expect("fixture demotion owner")
            .record
            .record("cp", "quarantined", 1),
    )
    .unwrap();
    let fresh = restarted(&r);
    fresh.admit_sync(SECTION_KEY, trusting(None)).unwrap();
    fresh.admit_sync("inst", trusting(None)).unwrap();
    assert_eq!(
        run(|l| fresh.trust_sight(&caller(SECTION_KEY), "cp", "x", l)).value,
        svc::TRUST_QUARANTINED
    );
    assert_eq!(
        run(|l| fresh.trust_sight(&caller("inst"), "cp", "x", l)).value,
        svc::TRUST_NEW
    );

    let pinned = restarted(&r);
    pinned
        .admit_sync(SECTION_KEY, trusting(Some("fp")))
        .unwrap();

    assert_eq!(
        run(|l| pinned.trust_sight(&caller(SECTION_KEY), "cp", "fp", l)).value,
        svc::TRUST_NEW
    );
    assert!(ready(r.s.demotions.as_ref().unwrap().record.list()).is_empty());
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn another_instance_declaring_the_same_kind_never_reaches_the_records_of_this_one() {
    let r = rig();
    put(&r.store, "k", "mine");
    let declares = || InstanceFacts {
        record_kinds: vec![KIND],
        ..InstanceFacts::default()
    };
    r.s.admit_sync("other", declares()).unwrap();
    r.s.admit_sync("elsewhere", declares()).unwrap();

    let elsewhere = Caller::for_test(
        (caller("elsewhere")).namespace().clone(),
        (caller("elsewhere")).kind(),
    );
    let everything = RecordsList {
        kind: "approval".into(),
        prefix: Vec::new(),
        after: None,
        limit: 0,
    };
    for who in [caller("other"), elsewhere] {
        let s = run(|l| r.s.records_get(&who, "approval", b"k", l));
        assert_eq!((s.outcome, s.value), (Outcome::Ready, svc::ABSENT));
        assert!(run(|l| r.s.records_list(&who, everything.clone(), l))
            .spans
            .is_empty());
    }

    let me = caller("inst");
    assert_eq!(
        run(|l| r.s.records_get(&me, "approval", b"k", l)).bytes,
        b"mine"
    );
    assert_eq!(
        run(|l| r.s.records_list(&me, everything.clone(), l)).bytes,
        b"kmine"
    );
}

/// Record reads that hold each call a while and count how many run at once.
#[derive(Default)]
struct Gauge {
    now: AtomicUsize,
    most: AtomicUsize,
    backend: NativeBackend,
}

impl busbar_contract::persistence::PersistenceBackend for Gauge {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.backend.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            let data = request.addresses.iter().any(|address| {
                address.namespace != busbar_contract::persistence::control::NAMESPACE.0
            });
            if data {
                let running = self.now.fetch_add(1, Ordering::SeqCst) + 1;
                self.most.fetch_max(running, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                self.now.fetch_sub(1, Ordering::SeqCst);
            }
            self.backend.read(request).await
        })
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.backend.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.backend.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.backend.clock(dataset)
    }
}

fn noop() -> Acked {
    Box::new(|_| {})
}

fn pooled(
    rt: &tokio::runtime::Runtime,
    backend: Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> KernelServices {
    let mut host =
        KernelServices::new().with_workers(Arc::new(OffloadWorkers::new(rt.handle().clone(), 64)));
    host = host.with_persistence(attach_backend(backend));
    host.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    host
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_burst_of_reads_never_runs_on_more_threads_than_the_pool_bound() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(2)
        .build()
        .unwrap();
    let gauge = Arc::new(Gauge::default());
    let s = pooled(&rt, gauge.clone());
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..40 {
        let tx = tx.clone();
        let ran = s.records_get(
            &caller("inst"),
            "approval",
            b"k",
            Box::new(move |a| tx.send(a.value).unwrap()),
        );
        assert!(matches!(ran, Ran::Later));
    }
    for _ in 0..40 {
        let answered = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(answered, Ok(svc::ABSENT));
    }
    assert!(gauge.most.load(Ordering::SeqCst) <= 2);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_store_call_the_pool_refuses_answers_failed_and_never_runs_inline() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let gauge = Arc::new(Gauge::default());
    let s = pooled(&rt, gauge.clone());
    rt.shutdown_background();
    let (tx, rx) = std::sync::mpsc::channel();
    let ran = s.records_get(
        &caller("inst"),
        "approval",
        b"k",
        Box::new(move |answer| tx.send(answer).unwrap()),
    );
    assert!(matches!(ran, Ran::Later));
    let answered = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert_eq!(
        (answered.outcome, answered.error),
        (Outcome::Failed, WORKERS_REFUSED)
    );
    assert_eq!(gauge.most.load(Ordering::SeqCst), 0);
}

/// Holds every job until the test runs it.
#[derive(Default)]
struct Held(Mutex<Vec<Box<dyn FnOnce() + Send>>>);

impl Held {
    fn drain(&self) -> usize {
        let jobs = std::mem::take(&mut *self.0.lock().unwrap());
        let n = jobs.len();
        jobs.into_iter().for_each(|job| job());
        n
    }
}

impl Offload for Arc<Held> {
    fn run(&self, job: Box<dyn FnOnce() + Send>) {
        self.0.lock().unwrap().push(job);
    }
    fn run_async(&self, job: AsyncJob) {
        self.run(Box::new(move || ready(job)));
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn native_record_drain_waits_for_admitted_unpolled_store_housekeeping() {
    let backend = Arc::new(NativeBackend::default());
    let store = Arc::new(ready(native_attach(backend)));
    let held = Arc::new(Held::default());
    let services = KernelServices::from_inputs(CoreServicesInputs {
        persistence: Arc::clone(&store),
        workers: Arc::new(Arc::clone(&held)),
        demotions: demotions(&store),
        demotion_owner: None,
        tickets: None,
        standing: Arc::new(|principal, _| Some(Arc::clone(principal))),
        judge: Arc::new(FakeGuard::default()),
        ledger: None,
    });
    services.trust_resync_tick();
    assert_eq!(
        held.0.lock().unwrap().len(),
        1,
        "actual Store upkeep is admitted but not polled"
    );
    assert!(
        !services.drain(Duration::ZERO),
        "an empty record queue cannot certify an admitted Store job as drained"
    );
    assert_eq!(held.drain(), 1);
    assert!(services.drain(Duration::ZERO));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_demotion_is_written_on_the_pool_and_the_sighting_answers_after_it() {
    let r = rig();
    let held = Arc::new(Held::default());
    let s = restarted(&r).with_workers(Arc::new(Arc::clone(&held)));
    s.admit_sync("inst", trusting(Some("fp"))).unwrap();
    ready(s.trust_rule_reviewed("inst/cp", crate::trust::book::Ruling::Approve)).unwrap();
    let (slot, later) = recorder();
    let ran = s.trust_sight(&caller("inst"), "cp", "moved", later);

    assert!(matches!(ran, Ran::Later));
    assert!(slot.lock().unwrap().is_none());
    assert!(ready(r.s.demotions.as_ref().unwrap().record.list()).is_empty());
    assert_eq!(held.drain(), 1);
    assert_eq!(
        slot.lock().unwrap().take().unwrap().value,
        svc::TRUST_DRIFTED
    );
    assert_eq!(
        ready(r.s.demotions.as_ref().unwrap().record.list()).len(),
        1
    );

    let s2 = run(|l| s.trust_sight(&caller("inst"), "cp", "moved", l));
    assert_eq!(s2.value, svc::TRUST_QUARANTINED);
    assert_eq!(held.drain(), 0);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_durable_record_with_no_pool_judges_nothing() {
    let r = rig();
    let d = r.s.demotions.as_ref().unwrap();
    let s = KernelServices::new().with_demotions(Arc::clone(&d.record), SECTION_KEY);
    s.admit_sync("inst", trusting(Some("fp"))).unwrap();
    let a = run(|l| s.trust_sight(&caller("inst"), "cp", "moved", l));
    assert_eq!((a.outcome, a.error), (Outcome::Refused, NO_WORKERS));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_instance_declaring_a_signing_domain_another_holds_is_refused() {
    let r = rig();
    let taker = InstanceFacts {
        signing: Some(Signing {
            domain: "dom".into(),
            kid_prefix: "x-".into(),
        }),
        ..InstanceFacts::default()
    };
    let refused = r.s.admit_sync("taker", taker.clone()).unwrap_err();
    assert_eq!(
        refused,
        AdmitRefused::DomainHeld {
            domain: "dom".into(),
            held_by: "inst".into(),
            asked_by: "taker".into(),
        }
    );
    let said = refused.to_string();
    assert!(said.contains("`inst`") && said.contains("`taker`"));

    assert!(r.s.facts(&caller("taker")).is_none(), "not admitted");

    r.s.admit_sync(
        "inst",
        InstanceFacts {
            signing: taker.signing,
            ..InstanceFacts::default()
        },
    )
    .unwrap();
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_burst_of_writes_is_one_batch_and_the_writer_reads_it_at_once() {
    let r = rig();
    let held = Arc::new(Held::default());
    let s = writer(&r.store, Arc::new(Arc::clone(&held)));
    let declares = || InstanceFacts {
        record_kinds: vec![KIND],
        ..InstanceFacts::default()
    };
    s.admit_sync("inst", declares()).unwrap();
    s.admit_sync("other", declares()).unwrap();
    let me = caller("inst");
    let bytes = |v: String| RecordBytes::new(v.into_bytes()).unwrap();
    for i in 0..50 {
        let key = format!("k{i:02}");
        s.record_write(
            &me,
            "approval",
            std::sync::Arc::<[u8]>::from(key.as_bytes().to_vec()),
            bytes(format!("v{i}")),
            noop(),
        )
        .unwrap();
    }

    assert_eq!(
        run(|l| s.records_get(&me, "approval", b"k07", l)).bytes,
        b"v7"
    );
    let stored = |who: &str, key: &[u8]| stored(&r.store, who, key);
    assert_eq!(stored("inst", b"k07"), None);

    s.record_write(
        &caller("other"),
        "approval",
        std::sync::Arc::<[u8]>::from(b"k07".to_vec()),
        bytes("theirs".into()),
        noop(),
    )
    .unwrap();

    assert_eq!(held.drain(), 1);
    assert_eq!(s.pending().queued(), 0);
    assert_eq!(stored("inst", b"k07"), Some(b"v7".to_vec()));
    assert_eq!(stored("inst", b"k49"), Some(b"v49".to_vec()));
    assert_eq!(stored("other", b"k07"), Some(b"theirs".to_vec()));

    s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(b"k50".to_vec()),
        bytes("v50".into()),
        noop(),
    )
    .unwrap();
    assert_eq!(held.drain(), 1);
    assert_eq!(stored("inst", b"k50"), Some(b"v50".to_vec()));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_flush_the_pool_refuses_leaves_the_writes_readable_and_queued_for_the_next() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let store = native_store();
    let mut s =
        KernelServices::new().with_workers(Arc::new(OffloadWorkers::new(rt.handle().clone(), 64)));
    s = s.with_persistence(store);
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    rt.shutdown_background();
    let me = caller("inst");
    let v = RecordBytes::new(b"v".to_vec()).unwrap();
    s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        v.clone(),
        noop(),
    )
    .unwrap();
    assert_eq!(run(|l| s.records_get(&me, "approval", b"k", l)).bytes, b"v");

    s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(b"k2".to_vec()),
        v,
        noop(),
    )
    .unwrap();
    assert_eq!(s.pending().queued(), 2);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_row_without_a_label_is_read_back_under_the_section_key_instance_and_no_other() {
    let r = rig();

    let d = r.s.demotions.as_ref().unwrap();
    ready(d.record.record("cp", "quarantined", 1)).unwrap();
    let fresh = restarted(&r);
    for label in [SECTION_KEY, "inst", "tools-2"] {
        fresh.admit_sync(label, trusting(None)).unwrap();
    }
    let sight = |label: &str| run(|l| fresh.trust_sight(&caller(label), "cp", "x", l)).value;
    assert_eq!(sight(SECTION_KEY), svc::TRUST_QUARANTINED);
    assert_eq!(sight("inst"), svc::TRUST_NEW);
    assert_eq!(sight("tools-2"), svc::TRUST_NEW);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_label_too_long_or_holding_a_control_character_is_refused_at_admit() {
    let r = rig();
    for label in [
        "a\u{1f}b".to_string(),
        "x\ny".to_string(),
        "l".repeat(65_536),
    ] {
        let refused =
            r.s.admit_sync(&label, InstanceFacts::default())
                .unwrap_err();
        assert_eq!(refused, AdmitRefused::LabelUnfit { len: label.len() });
        assert!(r.s.facts(&caller(&label)).is_none(), "not admitted");
    }
    r.s.admit_sync(&"l".repeat(65_535), InstanceFacts::default())
        .unwrap();
}

/// Record reads that hold every call until the test opens the gate.
#[derive(Default)]
struct GateState {
    open: bool,
    wakers: Vec<std::task::Waker>,
}
#[derive(Default)]
struct Gate {
    state: Mutex<GateState>,
    backend: NativeBackend,
}
impl Gate {
    fn open(&self) {
        let wakers = {
            let mut state = self.state.lock().unwrap();
            state.open = true;
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }
}
impl busbar_contract::persistence::PersistenceBackend for Gate {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.backend.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            if request.addresses.iter().any(|address| {
                address.namespace != busbar_contract::persistence::control::NAMESPACE.0
            }) {
                std::future::poll_fn(|context| {
                    let mut state = self.state.lock().unwrap();
                    if state.open {
                        std::task::Poll::Ready(())
                    } else {
                        state.wakers.push(context.waker().clone());
                        std::task::Poll::Pending
                    }
                })
                .await;
            }
            self.backend.read(request).await
        })
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.backend.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.backend.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.backend.clock(dataset)
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_call_past_the_pools_bound_answers_failed_at_once() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let gate = Arc::new(Gate::default());
    let mut s =
        KernelServices::new().with_workers(Arc::new(OffloadWorkers::new(rt.handle().clone(), 2)));
    s = s.with_persistence(attach_backend(gate.clone()));
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    for _ in 0..5 {
        let tx = tx.clone();
        let ran = s.records_get(
            &caller("inst"),
            "approval",
            b"k",
            Box::new(move |a| tx.send((a.outcome, a.error)).unwrap()),
        );
        assert!(matches!(ran, Ran::Later));
    }

    for _ in 0..3 {
        let a = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(a, Ok((Outcome::Failed, WORKERS_REFUSED)));
    }
    gate.open();
    for _ in 0..2 {
        let a = rx.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(a, Ok((Outcome::Ready, "")));
    }
}

struct Refusing {
    backend: NativeBackend,
}
impl busbar_contract::persistence::PersistenceBackend for Refusing {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.backend.info()
    }
    fn read(
        &self,
        request: Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.backend.read(request)
    }
    fn scan(
        &self,
        request: Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.backend.scan(request)
    }
    fn commit(
        &self,
        _candidate: busbar_contract::persistence::PreparedCandidate,
        _key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        Box::pin(async { Err(busbar_contract::persistence::Failure::Refused) })
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.backend.clock(dataset)
    }
}

type Answers = Arc<Mutex<Vec<Result<(), &'static str>>>>;

fn answers() -> (Answers, impl Fn() -> Acked) {
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = Arc::clone(&got);
    (got, move || {
        let g = Arc::clone(&g);
        Box::new(move |r| g.lock().unwrap().push(r)) as Acked
    })
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_write_is_answered_only_once_the_store_took_it() {
    let r = rig();
    let held = Arc::new(Held::default());
    let s = writer(&r.store, Arc::new(Arc::clone(&held)));
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    let (got, acked) = answers();
    let v = RecordBytes::new(b"v".to_vec()).unwrap();
    s.record_write(
        &caller("inst"),
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        v,
        acked(),
    )
    .unwrap();

    assert!(got.lock().unwrap().is_empty());
    assert_eq!(held.drain(), 1);
    assert_eq!(*got.lock().unwrap(), vec![Ok(())]);
    let stored = stored(&r.store, "inst", b"k");
    assert!(stored.is_some());
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_write_the_store_refuses_answers_failed_and_leaves_the_overlay() {
    let store = attach_backend(Arc::new(Refusing {
        backend: NativeBackend::default(),
    }));
    let held = Arc::new(Held::default());
    let mut s = KernelServices::new().with_workers(Arc::new(Arc::clone(&held)));
    s = s.with_persistence(store);
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    let (got, acked) = answers();
    let v = RecordBytes::new(b"v".to_vec()).unwrap();
    s.record_write(
        &caller("inst"),
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        v,
        acked(),
    )
    .unwrap();
    assert_eq!(held.drain(), 1);
    assert_eq!(*got.lock().unwrap(), vec![Err(WRITE_FAILED)]);
    assert_eq!(s.pending().queued(), 0);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_write_dropped_before_any_flush_answers_dropped() {
    let (got, acked) = answers();
    drop(crate::host_records::Owed::new(acked()));
    assert_eq!(*got.lock().unwrap(), vec![Err(WRITE_DROPPED)]);
}

fn writer(store: &Arc<CoreStore>, pool: Arc<dyn Offload>) -> KernelServices {
    let mut s = KernelServices::new().with_workers(pool);
    s = s.with_persistence(Arc::clone(store));
    s.admit_sync(
        "inst",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .unwrap();
    s
}

fn record(v: &str) -> RecordBytes {
    RecordBytes::new(v.as_bytes().to_vec()).unwrap()
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn every_answered_write_is_durable_once_across_a_graceful_restart() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(2)
        .build()
        .unwrap();
    let pool = || -> Arc<dyn Offload> { Arc::new(OffloadWorkers::new(rt.handle().clone(), 64)) };
    let backing = native_store();
    let s = writer(&backing, pool());
    let me = caller("inst");
    let (got, acked) = answers();
    for round in ["first", "last"] {
        for i in 0..100 {
            let key = format!("k{i:03}");
            let v = record(&format!("{round}{i}"));
            s.record_write(
                &me,
                "approval",
                std::sync::Arc::<[u8]>::from(key.as_bytes().to_vec()),
                v,
                acked(),
            )
            .unwrap();
        }
    }
    assert!(s.drain(std::time::Duration::from_secs(10)));
    assert_eq!(got.lock().unwrap().len(), 200);
    assert!(got.lock().unwrap().iter().all(Result::is_ok));
    drop(s);

    let fresh = writer(&backing, pool());
    let everything = RecordsList {
        kind: "approval".into(),
        prefix: Vec::new(),
        after: None,
        limit: 0,
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let ran = fresh.records_list(&me, everything, Box::new(move |a| tx.send(a).unwrap()));
    assert!(matches!(ran, Ran::Later));
    let listed = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert_eq!(listed.spans.len(), 100);
    let value = |n: usize| {
        let sp = listed.spans[n];
        let at = sp.value.offset as usize;
        listed.bytes[at..at + sp.value.len as usize].to_vec()
    };
    assert_eq!(value(0), b"last0");
    assert_eq!(value(99), b"last99");
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_write_past_the_queue_bound_is_refused_and_leaves_the_queued_value() {
    let backing = native_store();
    let held = Arc::new(Held::default());
    let s = writer(&backing, Arc::new(Arc::clone(&held)));
    let me = caller("inst");
    s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        record("v1"),
        noop(),
    )
    .unwrap();
    for i in 1..crate::host_records::QUEUE_CAP {
        s.record_write(
            &me,
            "approval",
            std::sync::Arc::<[u8]>::from(format!("f{i}").into_bytes()),
            record("v"),
            noop(),
        )
        .unwrap();
    }
    let refused = s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        record("v2"),
        noop(),
    );
    assert_eq!(refused, Err(QUEUE_FULL));

    assert_eq!(
        run(|l| s.records_get(&me, "approval", b"k", l)).bytes,
        b"v1"
    );

    assert_eq!(held.drain(), 1);
    assert_eq!(s.pending().queued(), 0);
    assert_eq!(stored(&backing, "inst", b"k"), Some(b"v1".to_vec()));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn the_tick_restarts_a_flush_the_pool_did_not_run() {
    let backing = native_store();
    let held = Arc::new(Held::default());
    let s = writer(&backing, Arc::new(Arc::clone(&held)));
    let (got, acked) = answers();
    s.record_write(
        &caller("inst"),
        "approval",
        std::sync::Arc::<[u8]>::from(b"k".to_vec()),
        record("v"),
        acked(),
    )
    .unwrap();

    drop(std::mem::take(&mut *held.0.lock().unwrap()));
    assert!(got.lock().unwrap().is_empty());
    assert_eq!(s.pending().queued(), 1);
    s.flush_tick();
    assert_eq!(held.drain(), 1);
    assert_eq!(*got.lock().unwrap(), vec![Ok(())]);
}

use crate::host_units::UnitRecord;
use busbar_contract::records::{ScopeRef, VirtualKey};

fn key_granting(grants: &[(&str, &str)]) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "k".into(),
        name: "k".into(),
        enabled: true,
        allowed_scopes: Some(
            grants
                .iter()
                .map(|(kind, value)| ScopeRef {
                    kind: (*kind).into(),
                    value: (*value).into(),
                })
                .collect(),
        ),
        ..VirtualKey::default()
    })
}

fn entitled(r: &Rig, unit: u64, principal: Option<Arc<VirtualKey>>, target: &str) -> bool {
    r.s.units().admitted(
        unit,
        UnitRecord {
            principal,
            depth: 0,
            delegate: None,
        },
    );
    r.s.entitled(&caller("inst"), Some(unit), target)
}

fn sees(r: &Rig, unit: u64, principal: &Arc<VirtualKey>) -> Vec<&'static str> {
    ["one", "two"]
        .into_iter()
        .filter(|item| {
            entitled(
                r,
                unit,
                Some(Arc::clone(principal)),
                &format!("item:{item}"),
            )
        })
        .collect()
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn two_grants_see_two_catalogues_and_a_third_sees_none() {
    let r = rig();
    assert_eq!(sees(&r, 1, &key_granting(&[("item", "one")])), vec!["one"]);
    assert_eq!(sees(&r, 2, &key_granting(&[("item", "two")])), vec!["two"]);
    assert!(sees(&r, 3, &key_granting(&[("item", "three")])).is_empty());
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_group_grant_without_the_item_grant_sees_nothing() {
    let r = rig();
    let key = key_granting(&[("group", "g")]);
    assert!(entitled(&r, 1, Some(Arc::clone(&key)), "group:g"));
    assert!(!(entitled(&r, 1, Some(key), "item:one")));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_dead_or_expired_key_sees_nothing() {
    let r = rig();
    let now_s = r.clock.load(Ordering::SeqCst) / 1000;
    let live = key_granting(&[("item", "one")]);
    assert!(entitled(&r, 1, Some(Arc::clone(&live)), "item:one"));
    let dead = |f: &dyn Fn(&mut VirtualKey)| {
        let mut k = (*live).clone();
        f(&mut k);
        Arc::new(k)
    };
    for k in [
        dead(&|k| k.enabled = false),
        dead(&|k| k.deleted_at = Some(1)),
        dead(&|k| k.expires_at = Some(now_s)),
    ] {
        assert!(!(entitled(&r, 2, Some(k), "item:one")));
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn entitlement_is_judged_against_the_principal_as_it_stands_now() {
    let mut r = rig();
    let admitted = key_granting(&[("item", "one"), ("item", "two")]);
    assert!(
        entitled(&r, 1, Some(Arc::clone(&admitted)), "standing:"),
        "unattached, the admitted principal stands"
    );
    let now: Arc<std::sync::Mutex<Option<Arc<VirtualKey>>>> = Arc::new(std::sync::Mutex::new(
        Some(key_granting(&[("item", "one")])),
    ));
    let live = Arc::clone(&now);
    r.s =
        r.s.with_standing(Arc::new(move |_, _| live.lock().unwrap().clone()));
    assert!(
        !(entitled(&r, 1, Some(Arc::clone(&admitted)), "item:two")),
        "the narrowed grant is the one judged"
    );
    assert!(entitled(&r, 1, Some(Arc::clone(&admitted)), "item:one"));
    *now.lock().unwrap() = None;
    assert!(
        !(entitled(&r, 1, Some(Arc::clone(&admitted)), "standing:")),
        "a revoked principal no longer stands"
    );
    assert!(!(entitled(&r, 1, Some(admitted), "item:one")));
    assert!(
        entitled(&r, 2, None, "standing:"),
        "an ungoverned unit stands"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_undeclared_scope_kind_is_not_entitled() {
    let r = rig();

    assert!(!(entitled(&r, 1, None, "other:one")));
    assert!(!(entitled(&r, 1, None, "no-kind-at-all")));
    assert!(entitled(&r, 1, None, "item:one"));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_unit_not_in_flight_or_no_unit_is_not_entitled_and_ungoverned_is() {
    let r = rig();
    let me = caller("inst");
    assert!(!(r.s.entitled(&me, None, "item:one")));
    assert!(!(r.s.entitled(&me, Some(9), "item:one")));
    assert!(entitled(&r, 9, None, "item:one:with:colons"));
    r.s.units().ended(9);
    assert!(!(r.s.entitled(&me, Some(9), "item:one")));
    let stranger = r.s.entitled(&caller("stranger"), Some(9), "item:one");
    assert!(!(stranger));
}

#[derive(Debug, PartialEq, Eq)]
struct TargetJudgement {
    authority: String,
    secure: bool,
    class: u32,
    refuse_private: bool,
    reach: bool,
}

/// Records every question, refuses the private fixture host and plaintext targets,
/// and pins admitted destinations to the fixture's public address.
#[derive(Default)]
struct FakeGuard {
    names: Mutex<Vec<String>>,
    targets: Mutex<Vec<TargetJudgement>>,
}

impl DestJudge for FakeGuard {
    fn judge_target(
        &self,
        target: Destination<'_>,
        refuse_private: bool,
        reach: bool,
        done: Box<dyn FnOnce(Admitted) + Send>,
    ) -> Option<Admitted> {
        self.targets.lock().unwrap().push(TargetJudgement {
            authority: target.authority.to_owned(),
            secure: target.secure,
            class: target.egress_class,
            refuse_private,
            reach,
        });
        // Keep the production open-web rule: a bare authority conveys no TLS intent.
        if !target.secure {
            return Some(Err(svc::DEST_PLAINTEXT.into()));
        }
        self.judge(target.authority, target.egress_class, refuse_private, done)
    }

    fn judge_name(&self, dest: &str, _class: u32, _refuse_private: bool) -> Result<(), u64> {
        self.names.lock().unwrap().push(dest.to_owned());
        if dest.contains("\x310.0.0.5") {
            Err(svc::DEST_INTERNAL)
        } else {
            Ok(())
        }
    }
    fn judge(
        &self,
        dest: &str,
        class: u32,
        refuse_private: bool,
        _done: Box<dyn FnOnce(Admitted) + Send>,
    ) -> Option<Admitted> {
        Some(
            self.judge_name(dest, class, refuse_private)
                .map(|()| {
                    let at: SocketAddr = "93.184.216.34:443".parse().unwrap();
                    (at, vec![at.ip()])
                })
                .map_err(|verdict| Refused {
                    verdict,
                    detail: Some("\x310.0.0.5".into()),
                }),
        )
    }
    fn judge_answer(&self, _: &str, _: &[IpAddr], _: u32) -> Result<(), DestRefusal> {
        Ok(())
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn judge_destination_answers_the_installed_guard_refusal() {
    let guard = Arc::new(FakeGuard::default());
    let s = KernelServices::new().with_dest_judge(guard.clone());
    assert_eq!(
        s.judge_destination(
            Destination {
                authority: "\x310.0.0.5:443",
                secure: true,
                egress_class: 4,
            },
            Box::new(|_| panic!("the fixture answers immediately")),
        ),
        Some(Err(svc::DEST_INTERNAL))
    );
    assert_eq!(
        *guard.targets.lock().unwrap(),
        vec![TargetJudgement {
            authority: "\x310.0.0.5:443".into(),
            secure: true,
            class: 4,
            refuse_private: false,
            reach: false,
        }]
    );
    assert_eq!(guard.names.lock().unwrap().len(), 1);
}

/// An egress class outside the defined `EGRESS_*` set fails CLOSED on a dial: refused before the guard is
/// asked, no address returned. Every defined class is judged as before.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn judge_destination_and_dial_refuse_an_undefined_egress_class() {
    use busbar_contract::conn::codes::{
        EGRESS_DEFAULT, EGRESS_LOOPBACK_ALLOWED, EGRESS_OPEN_WEB, EGRESS_PROVIDER,
    };
    let guard = Arc::new(FakeGuard::default());
    let s = KernelServices::new().with_dest_judge(guard.clone());
    for class in [5, 6, u32::MAX] {
        assert_eq!(
            s.judge_destination(
                Destination {
                    authority: "db.internal:443",
                    secure: true,
                    egress_class: class,
                },
                Box::new(|_| panic!("refused before the guard")),
            ),
            Some(Err(svc::DEST_NO_HOST)),
            "class {class}"
        );
        for dest in ["https://db.internal/", "db.internal:443"] {
            assert_eq!(
                s.judge_dial(
                    dest,
                    class,
                    Box::new(|_| panic!("refused before the guard"))
                ),
                Some(Err(svc::DEST_NO_HOST)),
                "class {class} {dest}"
            );
        }
    }
    assert!(
        guard.names.lock().unwrap().is_empty(),
        "the guard is never asked a name"
    );
    assert!(
        guard.targets.lock().unwrap().is_empty(),
        "the guard is never asked a target"
    );
    for class in [
        EGRESS_DEFAULT,
        EGRESS_PROVIDER,
        EGRESS_OPEN_WEB,
        EGRESS_LOOPBACK_ALLOWED,
    ] {
        assert_eq!(
            s.judge_dial(
                "https://api.example.com/",
                class,
                Box::new(|_| panic!("no pend"))
            ),
            Some(Ok("93.184.216.34:443".parse().unwrap())),
            "class {class}"
        );
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn judge_destination_answers_the_installed_guard_admission() {
    let guard = Arc::new(FakeGuard::default());
    let s = KernelServices::new().with_dest_judge(guard.clone());
    assert_eq!(
        s.judge_destination(
            Destination {
                authority: "api.example.com:443",
                secure: true,
                egress_class: 0,
            },
            Box::new(|_| panic!("the fixture answers immediately")),
        ),
        Some(Ok("93.184.216.34:443".parse().unwrap()))
    );
    assert_eq!(
        s.judge_dial("api.example.com:443", 0, Box::new(|_| panic!("no pend"))),
        Some(Err(svc::DEST_PLAINTEXT)),
        "a bare authority must not acquire secure intent from its port"
    );
    assert_eq!(
        *guard.targets.lock().unwrap(),
        [true, false].map(|secure| TargetJudgement {
            authority: "api.example.com:443".into(),
            secure,
            class: 0,
            refuse_private: false,
            reach: false,
        })
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_emit_reaches_only_its_own_open_session() {
    let services = KernelServices::new();
    let me = caller("door");
    let written: Arc<std::sync::Mutex<Vec<Vec<u8>>>> = Arc::default();
    let sink = {
        let written = Arc::clone(&written);
        Arc::new(move |b: &[u8]| {
            written.lock().unwrap().push(b.to_vec());
            true
        }) as CarrierSink
    };
    let session = services.open_carrier_session(&me, &"key-1".into(), sink);
    // The live emit: a plane's `PlaneOut::Emit` (plane_driver/port.rs `LineEffects::emit`, and the tick's
    // emits) is `line_carriers().emit_from_plane` under the emitting instance's incarnation. `true` is the
    // line written (READY on the old call), `false` the emit dropped (REFUSED on the old call).
    let emit = |from: &Caller, session: u64, bytes: &[u8]| {
        services
            .line_carriers()
            .emit_from_plane(from.incarnation(), session, bytes)
    };
    assert!(emit(&me, session, b"{\"ping\":1}\n"));

    assert!(!emit(&caller("elsewhere"), session, b"x"));

    assert!(!emit(&me, session + 1000, b"x"));

    assert!(
        !emit(&caller("door"), session, b"replacement"),
        "a reopened plane with equal namespace cannot use the earlier incarnation's session"
    );
    services.close_carrier_session(session);
    assert!(!emit(&me, session, b"x"));
    assert_eq!(*written.lock().unwrap(), vec![b"{\"ping\":1}\n".to_vec()]);

    let gone = services.open_carrier_session(&me, &"key-1".into(), Arc::new(|_: &[u8]| false));
    assert!(!emit(&me, gone, b"x"));
    assert!(!emit(&me, gone, b"x"));
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_declared_chain_the_host_cannot_keep_refuses_the_admit() {
    let r = rig();
    for (kind, framing) in [
        (0, 99),
        (7, busbar_contract::plane::codes::CHAIN_LENGTH_PREFIXED),
    ] {
        let refused =
            r.s.admit_sync(
                "chained",
                InstanceFacts {
                    record_kinds: vec![KIND],
                    record_chains: vec![busbar_contract::plane::codes::RecordChain {
                        kind,
                        framing,
                        flags: 0,
                        _reserved: 0,
                    }],
                    ..InstanceFacts::default()
                },
            )
            .unwrap_err();
        assert_eq!(refused, AdmitRefused::ChainUnknown { kind, framing });
        assert!(r.s.facts(&caller("chained")).is_none(), "not admitted");
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn an_instance_declaring_a_kernel_record_kind_is_refused_at_admit() {
    let r = rig();
    for kind in [
        crate::governance::TICKET_RECORD_KIND,
        crate::host_work::WORK_SCHEMA.as_str(),
        crate::host_chains::CHAIN_LIFE_SCHEMA.as_str(),
    ] {
        let refused =
            r.s.admit_sync(
                "squatter",
                InstanceFacts {
                    record_kinds: vec![KIND, RecordSchemaId::new(kind)],
                    conditional_record_kinds: vec![1],
                    record_retentions: vec![busbar_contract::plane::codes::RecordRetention {
                        kind: 1,
                        rule: busbar_contract::host_records::RETENTION_TERMINAL_ONLY,
                    }],
                    ..InstanceFacts::default()
                },
            )
            .expect_err("kernel record schemas cannot be declared by an instance");
        assert_eq!(
            refused,
            AdmitRefused::KindReserved {
                instance: "squatter".into(),
                kind,
            }
        );
        let words = refused.to_string();
        assert!(
            words.contains("`squatter`") && words.contains(kind) && words.contains("kernel"),
            "the refusal names the instance, the kind and why: {words}"
        );
        assert!(r.s.facts(&caller("squatter")).is_none(), "not admitted");
        assert_eq!(r.s.record_retention("squatter", kind), Retention::Age);
        let value = RecordBytes::new(b"forged host state".to_vec()).unwrap();
        assert_eq!(
            r.s.record_write(
                &caller("squatter"),
                kind,
                std::sync::Arc::<[u8]>::from(b"key".to_vec()),
                value,
                Box::new(|_| panic!("an unadmitted instance queued a write"))
            ),
            Err(NOT_ADMITTED)
        );
    }
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn an_admit_parked_in_the_store_never_stalls_another_instances_host_service() {
    use trust_ordering_tests::native::*;
    let r = Rig::new().await;
    r.backend.park_scan.store(true, Ordering::SeqCst);
    let node = r.node.clone();
    let admission = tokio::spawn(async move { node.admit(&"other".into(), facts()).await });
    entered(&r.backend).await;
    assert_eq!(
        r.node.trust_unreached(&caller(), PEER).value,
        svc::TRUST_NEW
    );
    assert!(r.node.instances.try_lock().is_ok());
    r.backend.release.notify_one();
    admission.await.unwrap().unwrap();
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_trust_decision_the_store_refused_never_takes_effect() {
    use trust_ordering_tests::native::*;
    let r = Rig::new().await;
    r.observe(ORIGINAL).await;
    r.backend.refuse_commit.store(true, Ordering::SeqCst);
    assert!(matches!(
        r.node.trust_rule_reviewed(KEY, Ruling::Approve).await,
        Err(TrustRefused::Store(_))
    ));
    assert_eq!(judged(&r.node, None), Err(Distrust::NotApproved));
    r.backend.refuse_commit.store(false, Ordering::SeqCst);
    r.node
        .trust_rule_reviewed(KEY, Ruling::Approve)
        .await
        .unwrap();
    assert_eq!(judged(&r.node, None), Ok(()));
}

async fn ticket_result(
    services: &KernelServices,
    caller: Caller,
    unit: Option<u64>,
    ttl: u64,
    record: &[u8],
) -> Stored {
    let (send, receive) = tokio::sync::oneshot::channel();
    match services.ticket_mint(
        &caller,
        unit,
        ttl,
        record,
        Box::new(move |answer| {
            let _ = send.send(answer);
        }),
    ) {
        Ran::Now(answer) => answer,
        Ran::Later => receive.await.expect("native ticket mint answers"),
    }
}

type Minted = (String, String, u64, Vec<u8>);

/// A press that mints `<prefix><key>:<ttl>` and expires at `now + ttl`, keeping what it was handed.
#[derive(Default)]
struct Press(Mutex<Vec<Minted>>);

#[async_trait::async_trait]
impl TicketPress for Press {
    async fn mint(
        &self,
        key_id: &str,
        prefix: &str,
        ttl_secs: u64,
        record: &[u8],
        now: u64,
    ) -> Result<(String, u64), crate::governance::TicketRefusal> {
        self.0.lock().unwrap().push((
            key_id.to_string(),
            prefix.to_string(),
            ttl_secs,
            record.to_vec(),
        ));
        Ok((format!("{prefix}{key_id}:{ttl_secs}"), now + ttl_secs))
    }
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_credential_consumer_prefix_has_one_instance_owner() {
    let r = rig();
    let facts = || InstanceFacts {
        ticket_prefix: Some("delegated_".into()),
        ..InstanceFacts::default()
    };
    r.s.admit_sync("first-consumer", facts())
        .expect("first owner");
    r.s.admit_sync("first-consumer", facts())
        .expect("same owner re-admission");
    assert!(
        r.s.admit_sync("other-consumer", facts()).is_err(),
        "two instances cannot redeem credentials from the same consumer namespace"
    );
    assert_eq!(
        r.s.ticket_prefix_of("first-consumer").as_deref(),
        Some("delegated_")
    );
    assert_eq!(r.s.ticket_prefix_of("other-consumer"), None);
    assert!(
        r.s.admit_sync("first-consumer", InstanceFacts::default())
            .is_err(),
        "re-admission cannot release a namespace while its signed credentials may still exist"
    );
    assert_eq!(
        r.s.ticket_prefix_of("first-consumer").as_deref(),
        Some("delegated_")
    );
    r.s.admit_sync(
        "separate-consumer",
        InstanceFacts {
            ticket_prefix: Some("separate_".into()),
            ..InstanceFacts::default()
        },
    )
    .expect("an independent namespace is admitted");
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_ticket_is_minted_for_the_units_principal_under_the_declared_prefix() {
    let mut r = rig();
    r.s.admit(
        &"minter".into(),
        InstanceFacts {
            ticket_prefix: Some("tk_".into()),
            ..InstanceFacts::default()
        },
    )
    .await
    .unwrap();
    let principal = Arc::new(VirtualKey {
        id: "vk_caller".into(),
        ..VirtualKey::default()
    });
    r.s.units().admitted(
        7,
        UnitRecord {
            principal: Some(Arc::clone(&principal)),
            depth: 0,
            delegate: None,
        },
    );

    let no_press = ticket_result(&r.s, caller("minter"), Some(7), 600, b"{}").await;
    assert_eq!(
        (no_press.outcome, no_press.error),
        (Outcome::Refused, TICKET_NO_PRESS)
    );
    let press = Arc::new(Press::default());
    r.s = r.s.with_tickets(Arc::clone(&press) as Arc<dyn TicketPress>);
    let minted = ticket_result(&r.s, caller("minter"), Some(7), 600, b"{\"m\":1}").await;
    assert_eq!(minted.outcome, Outcome::Ready);
    assert_eq!(minted.bytes, b"tk_vk_caller:600");
    assert_eq!(
        minted.value,
        r.clock.load(Ordering::SeqCst) / 1_000 + 600,
        "the wall clock's seconds plus the lifetime"
    );
    assert_eq!(
        press.0.lock().unwrap().as_slice(),
        &[(
            "vk_caller".to_string(),
            "tk_".to_string(),
            600,
            b"{\"m\":1}".to_vec()
        )]
    );

    let none = ticket_result(&r.s, caller("minter"), None, 600, b"{}").await;
    assert_eq!(none.error, TICKET_NO_PRINCIPAL);
    r.s.units().admitted(
        8,
        UnitRecord {
            principal: None,
            depth: 0,
            delegate: None,
        },
    );
    let anonymous = ticket_result(&r.s, caller("minter"), Some(8), 600, b"{}").await;
    assert_eq!(anonymous.error, TICKET_NO_PRINCIPAL);
    let unprefixed = ticket_result(&r.s, caller("inst"), Some(7), 600, b"{}").await;
    assert_eq!(unprefixed.error, TICKET_NO_PREFIX);
    assert_eq!(
        press.0.lock().unwrap().len(),
        1,
        "a refused mint never reaches the press"
    );
    assert_eq!(r.s.ticket_prefix_of("minter").as_deref(), Some("tk_"));
    assert_eq!(r.s.ticket_prefix_of("inst"), None);
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_trust_decision_made_through_another_node_takes_effect_within_one_window() {
    use crate::trust::book::Ruling;
    let r = rig();
    let me = caller("inst");
    let b = restarted(&r);
    b.admit_sync("inst", trusting(Some("fp"))).unwrap();
    assert_eq!(
        run(|l| r.s.trust_sight(&me, "cp", "c1", l)).value,
        svc::TRUST_NEW,
        "a first sighting on node a"
    );
    ready(r.s.trust_rule_reviewed("inst/cp", Ruling::Approve)).unwrap();
    assert_eq!(
        b.trust_unreached(&me, "cp").value,
        svc::TRUST_NEW,
        "node b has not re-synced yet"
    );
    b.trust_resync_tick();
    assert_eq!(
        b.trust_unreached(&me, "cp").value,
        svc::TRUST_SAME,
        "node b applies the approval node a kept"
    );
}

#[path = "trust_resync_tests.rs"]
#[cfg(busbar_unit_tests = "c")]
mod trust_resync_tests;

#[path = "trust_ordering_tests.rs"]
#[cfg(busbar_unit_tests = "c")]
mod trust_ordering_tests;

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn an_instance_whose_trust_records_cannot_be_read_is_not_admitted() {
    use trust_ordering_tests::native::*;
    let r = Rig::new().await;
    r.backend.refuse_scan.store(true, Ordering::SeqCst);
    assert!(matches!(
        r.node.admit(&"unread".into(), facts()).await,
        Err(AdmitRefused::TrustUnread(_))
    ));
    assert!(r
        .node
        .facts(&Caller::for_test("unread".into(), (caller()).kind()))
        .is_none());
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn ticket_press_receives_the_exact_host_unit_caller_and_principal() {
    struct BoundPress {
        principal: Arc<VirtualKey>,
    }
    #[async_trait::async_trait]
    impl TicketPress for BoundPress {
        async fn mint(
            &self,
            _: &str,
            _: &str,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> Result<(String, u64), crate::governance::TicketRefusal> {
            panic!("the host must use unit-aware minting")
        }
        async fn mint_for_unit(
            &self,
            unit: u64,
            caller: &Caller,
            principal: &Arc<VirtualKey>,
            prefix: &str,
            ttl_secs: u64,
            record: &[u8],
            now: u64,
        ) -> Result<(String, u64), crate::governance::TicketRefusal> {
            assert_eq!(unit, 71);
            assert_eq!(caller.namespace().as_ref(), "minter");
            assert!(Arc::ptr_eq(principal, &self.principal));
            assert_eq!(principal.generation_hash, "full-generation-binding");
            assert_eq!(prefix, "tk_");
            assert_eq!(record, b"opaque");
            Ok(("published".into(), now + ttl_secs))
        }
    }
    let mut r = rig();
    r.s.admit(
        &"minter".into(),
        InstanceFacts {
            ticket_prefix: Some("tk_".into()),
            ..InstanceFacts::default()
        },
    )
    .await
    .unwrap();
    let principal = Arc::new(VirtualKey {
        id: "vk_caller".into(),
        generation_hash: "full-generation-binding".into(),
        ..VirtualKey::default()
    });
    r.s.units().admitted(
        71,
        UnitRecord {
            principal: Some(Arc::clone(&principal)),
            depth: 0,
            delegate: None,
        },
    );
    r.s = r.s.with_tickets(Arc::new(BoundPress { principal }));
    let result = ticket_result(&r.s, caller("minter"), Some(71), 600, b"opaque").await;
    assert_eq!(result.outcome, Outcome::Ready);
    assert_eq!(result.bytes, b"published");
}

/// A2-VERIFY-USE (review 2, item 2): a unit admitted on a delegated `bbd_` token is refused a
/// ticket before any press is asked. The press binds the principal's key id, which names the
/// root: its ticket would redeem as the root's row.
#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_unit_admitted_on_a_delegated_token_is_refused_a_ticket() {
    use crate::governance::delegate_token::{DelegateKeyset, DelegateMint, DelegateScopes};
    use crate::governance::signing::{TokenSigner, DEFAULT_KID};
    use crate::governance::{GovState, NewKeySpec};
    struct NoPress;
    #[async_trait::async_trait]
    impl TicketPress for NoPress {
        async fn mint(
            &self,
            _: &str,
            _: &str,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> Result<(String, u64), crate::governance::TicketRefusal> {
            panic!("a delegated unit never reaches a press")
        }
        async fn mint_for_unit(
            &self,
            _: u64,
            _: &Caller,
            _: &Arc<VirtualKey>,
            _: &str,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> Result<(String, u64), crate::governance::TicketRefusal> {
            panic!("a delegated unit never reaches a press")
        }
    }
    const SECRET: [u8; 32] = [23; 32];
    let gov = GovState::new_with_core(
        crate::real_store::core().await,
        None,
        Some(TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID)),
    )
    .await
    .expect("native governance");
    let (root, _) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "delegating root".into(),
                plane_scopes: Some(vec![busbar_contract::records::ScopeRef::of("pool", "a")]),
                ..Default::default()
            },
            2_000,
            1_000,
        )
        .await
        .expect("root");
    let sc: DelegateScopes = [("pool".to_owned(), vec!["a".to_owned()])]
        .into_iter()
        .collect();
    let token = DelegateKeyset::new(&SECRET, &[])
        .expect("keyset")
        .mint(&DelegateMint {
            sub: &root.id,
            g: crate::governance::binding_generation(&root.generation_hash),
            ch: &[],
            sc: &sc,
            a: None,
            iat: 1_000,
            exp: 2_000,
            c: None,
            via: None,
        })
        .expect("delegate")
        .token;
    let authority =
        match crate::auth::keys_arm_verdict(Some(&gov), Some(token.as_str()), 1_000, None) {
            crate::auth::ChainVerdict::Identified {
                signed_authority: Some(authority),
                ..
            } => authority,
            _ => panic!("the delegate verifies on the data plane"),
        };
    let mut r = rig();
    r.s.admit(
        &"minter".into(),
        InstanceFacts {
            ticket_prefix: Some("tk_".into()),
            ..InstanceFacts::default()
        },
    )
    .await
    .unwrap();
    assert!(r
        .s
        .units()
        .pre_admitted_signed_for(73, &caller("minter"), authority, 0));
    r.s = r.s.with_tickets(Arc::new(NoPress));
    let result = ticket_result(&r.s, caller("minter"), Some(73), 600, b"opaque").await;
    assert_eq!(result.outcome, Outcome::Refused);
    assert!(result.bytes.is_empty(), "no ticket text");
    assert_eq!(
        result.error,
        "no ticket is minted: a delegated credential mints no ticket"
    );
    assert_eq!(
        svc::TicketRefused::of(result.value).code,
        svc::TICKET_REFUSED_OTHER
    );
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_refused_mint_carries_the_presss_code_retry_and_reason() {
    use crate::governance::TicketRefusal;
    struct Saturated(TicketRefusal);
    #[async_trait::async_trait]
    impl TicketPress for Saturated {
        async fn mint(
            &self,
            _: &str,
            _: &str,
            _: u64,
            _: &[u8],
            _: u64,
        ) -> Result<(String, u64), TicketRefusal> {
            Err(self.0)
        }
    }
    for (refusal, code) in [
        (
            TicketRefusal::KeySaturated {
                retry_after_secs: 77,
            },
            svc::KEY_SATURATED,
        ),
        (
            TicketRefusal::NodeSaturated {
                retry_after_secs: 16,
            },
            svc::NODE_SATURATED,
        ),
        (TicketRefusal::NotKept, svc::TICKET_REFUSED_OTHER),
    ] {
        let mut r = rig();
        r.s.admit(
            &"minter".into(),
            InstanceFacts {
                ticket_prefix: Some("tk_".into()),
                ..InstanceFacts::default()
            },
        )
        .await
        .unwrap();
        r.s.units().admitted(
            72,
            UnitRecord {
                principal: Some(Arc::new(VirtualKey {
                    id: "vk_saturated".into(),
                    ..VirtualKey::default()
                })),
                depth: 0,
                delegate: None,
            },
        );
        r.s = r.s.with_tickets(Arc::new(Saturated(refusal)));
        let result = ticket_result(&r.s, caller("minter"), Some(72), 600, b"opaque").await;
        assert_eq!(result.outcome, Outcome::Refused);
        assert_eq!(result.error, refusal.reason());
        assert_eq!(
            svc::TicketRefused::of(result.value),
            svc::TicketRefused {
                code,
                retry_after_secs: refusal.retry_after_secs(),
            }
        );
    }
}

/// A2-VERIFY-USE (review 2, item 2; S1-S2): the host's live re-check re-resolves a unit's
/// principal by its key id (`GovResolve::resolve_by_sub`), which for a unit admitted on a
/// delegated `bbd_` token names the ROOT. The row it answers is never the unit's principal: an
/// entitlement is judged against the effective key rebuilt over it, so the delegate reaches
/// only what its token names, and no path hands the unit the root's row.
#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn a_delegated_unit_is_judged_as_its_effective_key_never_the_root_row() {
    use crate::governance::delegate_token::{DelegateKeyset, DelegateMint, DelegateScopes};
    use crate::governance::signing::{TokenSigner, DEFAULT_KID};
    use crate::governance::{GovState, NewKeySpec};
    use busbar_contract::records::ScopeRef;
    const SECRET: [u8; 32] = [29; 32];
    let mut r = rig();
    let now = r.clock.load(Ordering::SeqCst) / 1_000;
    let gov = Arc::new(
        GovState::new_with_core(
            crate::real_store::core().await,
            None,
            Some(TokenSigner::from_secret_bytes(&SECRET, DEFAULT_KID)),
        )
        .await
        .expect("native governance"),
    );
    let item = |value: &str| ScopeRef {
        kind: "item".into(),
        value: value.into(),
    };
    let (root, _) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "delegating root".into(),
                plane_scopes: Some(vec![item("one"), item("two")]),
                ..Default::default()
            },
            now + 3_600,
            now,
        )
        .await
        .expect("root");
    let sc: DelegateScopes = [("item".to_owned(), vec!["one".to_owned()])]
        .into_iter()
        .collect();
    let token = DelegateKeyset::new(&SECRET, &[])
        .expect("keyset")
        .mint(&DelegateMint {
            sub: &root.id,
            g: crate::governance::binding_generation(&root.generation_hash),
            ch: &[],
            sc: &sc,
            a: None,
            iat: now,
            exp: now + 600,
            c: None,
            via: None,
        })
        .expect("delegate")
        .token;
    let authority =
        match crate::auth::keys_arm_verdict(Some(&*gov), Some(token.as_str()), now, None) {
            crate::auth::ChainVerdict::Identified {
                signed_authority: Some(authority),
                ..
            } => authority,
            _ => panic!("the delegate verifies on the data plane"),
        };
    assert!(r
        .s
        .units()
        .pre_admitted_signed_for(81, &caller("inst"), authority, 0));
    r.s = r.s.with_standing(crate::plane_driver::policy_standing(
        Some(Arc::clone(&gov)),
        Default::default(),
    ));
    assert!(
        r.s.entitled(&caller("inst"), Some(81), "standing:"),
        "the delegate stands while its root does"
    );
    assert!(
        r.s.entitled(&caller("inst"), Some(81), "item:one"),
        "the delegate reaches what its token names"
    );
    assert!(
        !r.s.entitled(&caller("inst"), Some(81), "item:two"),
        "the root's row is never the delegated unit's principal"
    );
}

/// A guest record key or list prefix over the host key cap (1024 bytes) is refused at the host
/// service before it is scoped or queued.
#[test]
fn a_record_key_or_list_prefix_over_the_key_cap_is_refused_before_it_is_scoped() {
    let r = rig();
    let me = caller("inst");
    let long = vec![b'k'; 1025];
    let got = run(|l| r.s.records_get(&me, "approval", &long, l));
    assert_eq!(got.outcome, Outcome::Refused, "records.get");
    let listed = run(|l| {
        r.s.records_list(
            &me,
            RecordsList {
                kind: "approval".into(),
                prefix: long.clone(),
                after: None,
                limit: 0,
            },
            l,
        )
    });
    assert_eq!(listed.outcome, Outcome::Refused, "records.list");
    let written = r.s.record_write(
        &me,
        "approval",
        std::sync::Arc::<[u8]>::from(long.clone()),
        RecordBytes::new(b"v".to_vec()).unwrap(),
        Box::new(|_| {}),
    );
    assert!(written.is_err(), "records.write");
    assert_eq!(r.s.pending().queued(), 0, "nothing was queued");
}

/// One inspection names at most 1024 carrier sessions (one answer each); more is refused.
#[test]
fn an_inspection_naming_more_carrier_sessions_than_the_cap_is_refused() {
    use busbar_contract::services::codes::{
        InspectionError, InspectionObservation, InspectionQuery,
    };
    let r = rig();
    let me = caller("inst");
    let at_cap = InspectionQuery::CarrierSessions {
        sessions: (1..=1024).collect(),
    };
    match r.s.inspect(&me, None, &at_cap) {
        Ok(InspectionObservation::CarrierSessions(answers)) => assert_eq!(answers.len(), 1024),
        other => panic!("an inspection at the cap is answered: {other:?}"),
    }
    let over = InspectionQuery::CarrierSessions {
        sessions: (1..=1025).collect(),
    };
    assert_eq!(r.s.inspect(&me, None, &over), Err(InspectionError::Invalid));
}

/// A ticket record over the ceiling (65536 bytes) is refused before it is copied and never
/// reaches the press; a record at the ceiling is minted.
#[tokio::test]
async fn a_ticket_record_over_the_ceiling_is_refused_before_it_is_copied() {
    let mut r = rig();
    r.s.admit(
        &"minter".into(),
        InstanceFacts {
            ticket_prefix: Some("tk_".into()),
            ..InstanceFacts::default()
        },
    )
    .await
    .unwrap();
    r.s.units().admitted(
        7,
        UnitRecord {
            principal: Some(Arc::new(VirtualKey {
                id: "vk_caller".into(),
                ..VirtualKey::default()
            })),
            depth: 0,
            delegate: None,
        },
    );
    let press = Arc::new(Press::default());
    r.s = r.s.with_tickets(Arc::clone(&press) as Arc<dyn TicketPress>);
    let over = ticket_result(&r.s, caller("minter"), Some(7), 600, &vec![b'r'; 65_537]).await;
    // The refusal the serving press gives every unit-bound record today: not kept.
    let not_kept = crate::governance::TicketRefusal::NotKept;
    assert_eq!(
        (over.outcome, over.error, over.value),
        (
            Outcome::Refused,
            not_kept.reason(),
            svc::ticket_refused(not_kept.code(), not_kept.retry_after_secs())
        )
    );
    assert!(
        press.0.lock().unwrap().is_empty(),
        "an oversize record never reaches the press"
    );
    let at = ticket_result(&r.s, caller("minter"), Some(7), 600, &vec![b'r'; 65_536]).await;
    assert_eq!(at.outcome, Outcome::Ready);
    assert_eq!(press.0.lock().unwrap().len(), 1);
}

/// A guest record key, list prefix or chain scope is at most 1024 bytes: 1024 is taken, 1025 is refused with
/// the key-cap text.
#[test]
fn max_guest_key_admits_n_and_refuses_n_plus_one() {
    assert_eq!(MAX_GUEST_KEY, 1024);
    let r = rig();
    let me = caller("inst");
    let key = |n: usize| std::sync::Arc::<[u8]>::from(vec![b'k'; n]);
    let value = || RecordBytes::new(b"v".to_vec()).unwrap();
    assert_eq!(
        r.s.record_write(&me, "approval", key(1024), value(), Box::new(|_| {})),
        Ok(())
    );
    assert_eq!(
        r.s.record_write(&me, "approval", key(1025), value(), Box::new(|_| {})),
        Err(KEY_TOO_LARGE)
    );
    let at = run(|l| r.s.records_get(&me, "approval", &vec![b'k'; 1024], l));
    assert_ne!(at.outcome, Outcome::Refused, "a 1024-byte key is read");
    let over = run(|l| r.s.records_get(&me, "approval", &vec![b'k'; 1025], l));
    assert_eq!(over.outcome, Outcome::Refused);
}

/// One inspection names at most 1024 carrier sessions: 1024 are answered, 1025 are refused as invalid.
#[test]
fn max_inspect_sessions_admits_n_and_refuses_n_plus_one() {
    use busbar_contract::services::codes::{
        InspectionError, InspectionObservation, InspectionQuery,
    };
    assert_eq!(MAX_INSPECT_SESSIONS, 1024);
    let r = rig();
    let me = caller("inst");
    let sessions = |n: u64| InspectionQuery::CarrierSessions {
        sessions: (1..=n).collect(),
    };
    match r.s.inspect(&me, None, &sessions(1024)) {
        Ok(InspectionObservation::CarrierSessions(answers)) => assert_eq!(answers.len(), 1024),
        other => panic!("an inspection at the cap is answered: {other:?}"),
    }
    assert_eq!(
        r.s.inspect(&me, None, &sessions(1025)),
        Err(InspectionError::Invalid)
    );
}

// ---- PD-ERR2B: the plane-admission diagnostics BUSBAR-7096 and BUSBAR-7106 ----

/// What the fmt layer prints on this thread while the returned guard lives.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Printed {
    fn lines_of(&self, code: &str) -> Vec<String> {
        let tag = format!("diag={code}");
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains(&tag))
            .map(str::to_owned)
            .collect()
    }
}

fn print_diagnostics() -> (Printed, tracing::subscriber::DefaultGuard) {
    let printed = Printed::default();
    let writer = printed.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    (printed, guard)
}

/// BUSBAR-7106: an instance declaring a record kind the kernel keeps its own records under is
/// refused, and each refusal logs the code with the instance and the kind; an ordinary
/// declaration logs nothing.
#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_kernel_record_kind_declaration_logs_busbar_7106_naming_the_instance_and_kind() {
    let (printed, _logs) = print_diagnostics();
    let r = rig();
    r.s.admit_sync(
        "honest",
        InstanceFacts {
            record_kinds: vec![KIND],
            ..InstanceFacts::default()
        },
    )
    .expect("an ordinary declaration is admitted");
    assert!(
        printed.lines_of("BUSBAR-7106").is_empty(),
        "an admitted instance logs nothing"
    );
    for kind in [
        crate::governance::TICKET_RECORD_KIND,
        crate::host_work::WORK_SCHEMA.as_str(),
        crate::host_chains::CHAIN_LIFE_SCHEMA.as_str(),
    ] {
        let before = printed.lines_of("BUSBAR-7106").len();
        let refused =
            r.s.admit_sync(
                "squatter",
                InstanceFacts {
                    record_kinds: vec![KIND, RecordSchemaId::new(kind)],
                    ..InstanceFacts::default()
                },
            )
            .expect_err("kernel record schemas cannot be declared by an instance");
        assert!(matches!(refused, AdmitRefused::KindReserved { .. }));
        let lines = printed.lines_of("BUSBAR-7106");
        assert_eq!(lines.len(), before + 1, "one line per refusal: {lines:?}");
        let last = lines.last().unwrap();
        assert!(last.contains("squatter"), "{last}");
        assert!(last.contains(kind), "{last}");
    }
}

/// BUSBAR-7096: trust records that cannot be read refuse the instance and log the code with the
/// store's error; an instance whose records read logs nothing.
#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn unreadable_trust_records_log_busbar_7096_and_refuse_the_instance() {
    use trust_ordering_tests::native::*;
    let (printed, _logs) = print_diagnostics();
    let r = Rig::new().await;
    r.node
        .admit(&"readable".into(), facts())
        .await
        .expect("readable trust records admit the instance");
    assert!(
        printed.lines_of("BUSBAR-7096").is_empty(),
        "nothing logged while the records read"
    );
    r.backend.refuse_scan.store(true, Ordering::SeqCst);
    assert!(matches!(
        r.node.admit(&"unread".into(), facts()).await,
        Err(AdmitRefused::TrustUnread(_))
    ));
    let lines = printed.lines_of("BUSBAR-7096");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("error="), "{lines:?}");
}
/// What the node logs on this thread (every level) until the guard drops.
#[cfg(busbar_unit_tests = "c")]
#[derive(Clone, Default)]
struct HostSaid(Arc<Mutex<Vec<u8>>>);

#[cfg(busbar_unit_tests = "c")]
impl std::io::Write for HostSaid {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(busbar_unit_tests = "c")]
impl HostSaid {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[cfg(busbar_unit_tests = "c")]
fn host_listening() -> (tracing::subscriber::DefaultGuard, HostSaid) {
    let said = HostSaid::default();
    let writer = said.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    (guard, said)
}

#[cfg(busbar_unit_tests = "c")]
#[tokio::test]
async fn an_unreadable_demotion_set_at_boot_logs_busbar_7096() {
    use trust_ordering_tests::native::*;
    let r = Rig::new().await;
    r.backend.refuse_scan.store(true, Ordering::SeqCst);
    let (_guard, said) = host_listening();
    assert!(matches!(
        r.node.admit(&"unread".into(), facts()).await,
        Err(AdmitRefused::TrustUnread(_))
    ));
    let text = said.text();
    assert_eq!(text.matches("diag=BUSBAR-7096").count(), 1, "{text:?}");
    assert!(text.contains("ERROR"), "{text:?}");
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn a_plane_declaring_a_kernel_record_kind_is_refused_with_busbar_7106() {
    let r = rig();
    let (_guard, said) = host_listening();
    let refused = r.s.admit_sync(
        "kernel-kind-squatter",
        InstanceFacts {
            record_kinds: vec![RecordSchemaId::new(crate::governance::TICKET_RECORD_KIND)],
            ..InstanceFacts::default()
        },
    );
    match refused {
        Err(AdmitRefused::KindReserved { instance, kind }) => {
            assert_eq!(instance.as_ref(), "kernel-kind-squatter");
            assert_eq!(kind, crate::governance::TICKET_RECORD_KIND);
        }
        other => panic!("a kernel record kind is refused: {other:?}"),
    }
    let text = said.text();
    assert_eq!(text.matches("diag=BUSBAR-7106").count(), 1, "{text:?}");
    assert!(text.contains("ERROR"), "{text:?}");
    assert!(
        text.contains(crate::governance::TICKET_RECORD_KIND),
        "the diagnostic names the kind: {text:?}"
    );
}

#[cfg(busbar_unit_tests = "c")]
#[test]
fn the_entitlement_undeclared_scope_kind_diagnostic_is_logged_with_busbar_8021() {
    let r = rig();
    let (_guard, said) = host_listening();
    assert!(!entitled(&r, 1, None, "other:one"));
    let text = said.text();
    assert_eq!(text.matches("diag=BUSBAR-8021").count(), 1, "{text:?}");
    assert!(text.contains("scope_kind=other"), "{text:?}");
    assert!(text.contains("instance=inst"), "{text:?}");
}
