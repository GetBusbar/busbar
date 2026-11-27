// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WORK-TALLY: the two work counters the CI work-budget gate reads (`perf/work-budget.toml`) are counted at the
//! loader's own boundaries (`busbar_contract::work_count`): `Work::Crossing` where the loader calls into a plugin
//! (the one crossing place of `call`, which every kind adapter goes through) and `Work::StoreRoundTrip` where the
//! loader submits one request to the store plugin (the store adapter's one submit).
//!
//! The image is a real linked store image, admitted and opened through the registry exactly as production opens a
//! store (`test_host::NativeStores`: describe, the DRY_RUN check, open, `info`), and called through the
//! `PersistenceBackend` the kernel holds.
//!
//! The counters are process-wide and other tests of this binary cross concurrently. Every case therefore runs in
//! its own process (`own_process`: a fresh child of this test binary that runs only that test), where nothing
//! else crosses, and measures ONE run, asserted EXACTLY (a count that doubled is as red as a count that
//! vanished). No lock serialises the cases and no best-of-N hides another test's work.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use busbar_contract::caps::SlotSeal;
use busbar_contract::persistence::control::SLOT_NS;
use busbar_contract::persistence::{
    Address, AttemptId, Candidate, CommitKey, DatasetId, Decision, ExpectedValue, Failure,
    Mutation, NamespaceId, Predicate, PreparedCandidate, Read, ReadResult, Scan, CANDIDATE_VERSION,
};
use busbar_contract::plugin::KernelSeal;
use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_contract::work_count::Tally;
use busbar_contract::Secret;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_ports::binder::{
    BindError, ConfigBinder, DestDef, NetworkEndpoint, RefSource, TrustAnchor,
};
use busbar_ports::store::StoreHandle;

use crate::instance::{InstanceSpec, OpenPurpose, StoreSeal};
use crate::test_host::NativeStores;

/// The stub's dataset, atomic domain and clock authority (its `info` states them; every answer names them).
const DATASET: [u8; 16] = [0x31; 16];
const DOMAIN: [u8; 16] = [0x32; 16];
const AUTHORITY: [u8; 16] = [0x33; 16];
const OBSERVED_AT: u64 = 1_700_000_000;
/// The stub's verified identity (its stamp name).
const IDENTITY: &str = "work-tally-store";

/// Needs the stub's `read` made and was resumed from (one per address it was asked for).
static RESUMED: AtomicUsize = AtomicUsize::new(0);

/// The store image: every method answers OK with the records the store adapter decodes; `read` first makes one
/// NEED per address it is asked for (denied by the test host's Needs), so its chain parks and is resumed that
/// many times before its terminal answer.
mod image {
    use super::{AUTHORITY, DATASET, DOMAIN, OBSERVED_AT, RESUMED};
    use std::sync::atomic::Ordering;

    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::need::secret;
    use busbar_plugin_sdk::need::{ChainBytes, SecretHandle};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Records, Reply, Writer};
    use busbar_plugin_sdk::store as wire;
    use busbar_plugin_sdk::Store;

    pub struct TallyStore;

    impl Open for TallyStore {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(TallyStore)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
            // Inline (no F_BLOCKING_FILE), so a chain may NEED; ephemeral, so `info` answers DUR_EPHEMERAL.
            d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT);
        }
    }

    impl Store for TallyStore {
        async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let addresses = req.with(|bytes| {
                Records::new(bytes)
                    .filter(|rec| matches!(rec, Ok(rec) if rec.tag == wire::tag::ADDRESS))
                    .count()
            });
            for _ in 0..addresses {
                // Denied by the host; the answer does not matter, the park and the resume do.
                let _ = secret(SecretHandle(1)).await;
                RESUMED.fetch_add(1, Ordering::Relaxed);
            }
            let mut reply = Reply::new();
            let done = wire::ReadDone {
                code: wire::READ_VALUES,
                _r: 0,
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::READ_DONE, &done)?;
            for _ in 0..addresses {
                let absent = wire::ValueRec { found: 0, _r: 0 };
                reply.put_pod_tail(wire::tag::VALUE, &absent, &[])?;
            }
            Ok(reply)
        }

        async fn scan(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            let done = wire::ScanDone {
                code: wire::SCAN_PAGE,
                continuation: wire::SCAN_EXHAUSTED,
                generation: 0,
            };
            reply.put_pod(wire::tag::SCAN_DONE, &done)?;
            Ok(reply)
        }

        async fn commit(&self, _h: &'static Host, _cand: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            let done = wire::Committed {
                code: wire::COMMIT_APPLIED,
                _r: 0,
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::COMMITTED, &done)?;
            Ok(reply)
        }

        async fn clock(&self, _h: &'static Host, _dataset: ChainBytes) -> Result<Reply, Fail> {
            let mut reply = Reply::new();
            let clock = wire::ClockRec {
                observed_at: OBSERVED_AT,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::CLOCK, &clock)?;
            Ok(reply)
        }

        fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
            let info = wire::InfoRec {
                dataset: DATASET,
                atomic_domain: DOMAIN,
                clock_authority: AUTHORITY,
                physical_version: 1,
                durability: wire::DUR_EPHEMERAL,
            };
            out.put_pod(wire::tag::INFO, &info)?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Store, TallyStore, name: "work-tally-store");
}

/// Names the one test a child process of this binary runs (the child runs the case itself).
const OWN_PROCESS: &str = "BUSBAR_WORK_TALLY_OWN_PROCESS";

/// Runs `case` in a fresh process of this test binary that runs only the test `name` of this module: the work
/// counters are the process's, so no other test may cross while it measures. The parent passes only when that
/// child ran exactly this one test and it passed.
fn own_process(name: &str, case: impl FnOnce()) {
    let path = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    let full = format!("{path}::{name}");
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| *child == *full) {
        case();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", &full, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, &full)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{full} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}

/// The two counts the work-budget gate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Work {
    crossings: u64,
    store_round_trips: u64,
}

/// The work of one run of `run`, counter by counter.
fn measure(run: impl FnOnce()) -> Work {
    let before = Tally::now();
    run();
    let done = Tally::now().since(before);
    Work {
        crossings: done.crossings,
        store_round_trips: done.store_round_trips,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_time()
        .build()
        .expect("runtime")
}

fn seal() -> StoreSeal {
    Arc::new(|| -> Box<dyn KernelSeal + Send + Sync> {
        Box::new(busbar_contract::plugin::TestKernelSeal)
    })
}

fn spec(name: &str) -> InstanceSpec<'_> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity: IDENTITY,
        name,
        config_json: b"{}",
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
    }
}

/// The stub's binder: its config holds no secret, trust, dest or reference position (one that holds a value is
/// refused), and its CHECK states no network endpoint, so the only network authority it freezes is the empty
/// set; any endpoint is refused (fail closed).
struct TallyBinder;

impl ConfigBinder for TallyBinder {
    fn freeze_network(
        &self,
        _instance: u64,
        endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        if endpoints.is_empty() {
            Ok(())
        } else {
            Err(BindError::BadNetwork)
        }
    }
    fn bind(
        &self,
        _instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<Vec<u8>, BindError> {
        match secret_paths
            .iter()
            .chain(trust_paths)
            .chain(dest_paths)
            .chain(ref_paths)
            .next()
        {
            Some(pointer) => Err(BindError::NotAReference {
                pointer: (*pointer).into(),
            }),
            None => Ok(config.to_vec()),
        }
    }
    fn resolve_refs<'a>(
        &'a self,
        _instance: u64,
        _slot: u32,
        bound: Vec<u8>,
        _source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        Box::pin(async move { Ok(SecureVec::from(bound)) })
    }
    fn unbind(&self, _instance: u64) {}
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<Vec<u8>, BindError> {
        self.bind(
            instance,
            config,
            secret_paths,
            trust_paths,
            dest_paths,
            ref_paths,
        )
    }
    fn unbind_refs(&self, _instance: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(bound))
    }
    fn secret(&self, _instance: u64, _handle: u32) -> Option<SecretRef> {
        None
    }
    fn trust(&self, _instance: u64, _handle: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, _instance: u64, _handle: u32) -> Option<Arc<DestDef>> {
        None
    }
}

/// One registry over the linked stub image.
fn stores() -> NativeStores {
    let admitted =
        crate::test_host::admit_linked(&image::PLUGIN).expect("the linked store image admits");
    NativeStores::new(admitted, Arc::new(TallyBinder)).expect("one registry over the store image")
}

/// An opened stub instance. `handle` is declared first so it drops before the registry that opened it.
struct Opened {
    handle: StoreHandle,
    _stores: NativeStores,
}

fn opened(rt: &tokio::runtime::Runtime, name: &str) -> Opened {
    let stores = stores();
    let handle = rt
        .block_on(stores.open(&spec(name), seal()))
        .expect("the stub store opens");
    Opened {
        handle,
        _stores: stores,
    }
}

fn read(dataset: [u8; 16], addresses: usize) -> Arc<Read> {
    Arc::new(Read {
        dataset: DatasetId(dataset),
        addresses: (0..addresses)
            .map(|at| Address {
                namespace: [5; 16],
                key: at.to_le_bytes().to_vec(),
            })
            .collect(),
        time: None,
    })
}

fn scan(continued_without_generation: bool) -> Arc<Scan> {
    Arc::new(Scan {
        dataset: DatasetId(DATASET),
        namespace: NamespaceId([5; 16]),
        prefix: Vec::new(),
        after: continued_without_generation.then(|| b"k".to_vec()),
        generation: None,
        allow_change: false,
        max_items: 10,
        max_bytes: 1024,
    })
}

fn candidate(guard_slot_ns: bool) -> PreparedCandidate {
    let namespace = if guard_slot_ns { SLOT_NS.0 } else { [5; 16] };
    PreparedCandidate::new(Candidate {
        id: AttemptId {
            dataset: DatasetId(DATASET),
            writer_epoch: 1,
            writer: [2; 16],
            execution_epoch: 1,
            operation: [3; 16],
        },
        codec: CANDIDATE_VERSION,
        predicates: vec![Predicate {
            address: Address {
                namespace,
                key: b"a".to_vec(),
            },
            expected: ExpectedValue::Absent,
        }],
        mutations: vec![Mutation::Put {
            address: Address {
                namespace: [5; 16],
                key: b"a".to_vec(),
            },
            value: Secret::new(b"v".to_vec()),
        }],
        time: None,
        result: Secret::new(b"r".to_vec()),
    })
    .expect("a valid candidate")
}

fn key() -> CommitKey {
    CommitKey::slotted(4, 9, &SlotSeal::acquire_for_tests()).expect("slot 4, seq 9")
}

/// Opening a store crosses three times and submits no store request: the DRY_RUN check (the `open` entry with
/// `OPEN_DRY_RUN`), the `open` itself (each through the header's `open` entry), and the one sync `info` call the
/// store adapter makes (a plain call of the table).
#[test]
fn work_tally_an_open_counts_its_check_its_open_and_its_info() {
    own_process(
        "work_tally_an_open_counts_its_check_its_open_and_its_info",
        || {
            let rt = runtime();
            let stores = stores();
            let mut opened = 0usize;
            let work = measure(|| {
                opened += 1;
                let name = format!("open-{opened}");
                let handle = rt
                    .block_on(stores.open(&spec(&name), seal()))
                    .expect("the stub store opens");
                drop(handle);
            });
            assert_eq!(
                work,
                Work {
                    crossings: 3,
                    store_round_trips: 0
                },
                "an open is its check, its open and its info, and no store request"
            );
        },
    );
}

/// N calls into the image through the loader's call path raise the crossings by exactly N.
#[test]
fn work_tally_n_calls_into_a_plugin_are_n_crossings() {
    own_process("work_tally_n_calls_into_a_plugin_are_n_crossings", || {
        const N: u64 = 5;
        let rt = runtime();
        let store = opened(&rt, "n-calls");
        let backend = &store.handle.backend;
        let work = measure(|| {
            for _ in 0..N {
                let clock = rt
                    .block_on(backend.clock(DatasetId(DATASET)))
                    .expect("the stub answers its clock");
                assert_eq!(clock.authority, AUTHORITY);
            }
        });
        assert_eq!(
            work,
            Work {
                crossings: N,
                store_round_trips: N
            },
            "{N} store calls"
        );
    });
}

/// One read, one scan, one commit and one clock request are each exactly one store round trip and one crossing.
#[test]
fn work_tally_each_store_request_is_one_round_trip() {
    own_process("work_tally_each_store_request_is_one_round_trip", || {
        let one = Work {
            crossings: 1,
            store_round_trips: 1,
        };
        let rt = runtime();
        let store = opened(&rt, "each-request");
        let backend = &store.handle.backend;

        let work = measure(|| {
            let got = rt.block_on(backend.read(read(DATASET, 0)));
            assert!(
                matches!(&got, Ok(ReadResult::Values { values, .. }) if values.is_empty()),
                "{got:?}"
            );
        });
        assert_eq!(work, one, "one read");

        let work = measure(|| {
            let page = rt
                .block_on(backend.scan(scan(false)))
                .expect("the stub answers a page");
            assert!(page.rows.is_empty() && page.next.is_none());
        });
        assert_eq!(work, one, "one scan");

        let work = measure(|| {
            let got = rt.block_on(backend.commit(candidate(false), key()));
            assert!(matches!(got, Ok(Decision::Applied(_))), "{got:?}");
        });
        assert_eq!(work, one, "one commit");

        let work = measure(|| {
            let clock = rt
                .block_on(backend.clock(DatasetId(DATASET)))
                .expect("the stub answers its clock");
            assert_eq!(clock.unix_seconds, OBSERVED_AT);
        });
        assert_eq!(work, one, "one clock");
    });
}

/// A store request refused before it is submitted (another dataset, a continued scan that states no generation,
/// a commit the `control::admit` choke point refuses) never reaches the store: no round trip, no crossing.
#[test]
fn work_tally_a_store_request_refused_before_submit_is_not_a_round_trip() {
    own_process(
        "work_tally_a_store_request_refused_before_submit_is_not_a_round_trip",
        || {
            let none = Work {
                crossings: 0,
                store_round_trips: 0,
            };
            let rt = runtime();
            let store = opened(&rt, "refused");
            let backend = &store.handle.backend;

            let work = measure(|| {
                let got = rt.block_on(backend.read(read([0x77; 16], 1)));
                assert!(matches!(got, Err(Failure::Refused)), "{got:?}");
            });
            assert_eq!(work, none, "a read for another dataset");

            let work = measure(|| {
                let got = rt.block_on(backend.scan(scan(true)));
                assert!(matches!(got, Err(Failure::Refused)), "{got:?}");
            });
            assert_eq!(work, none, "a continued scan with no generation");

            let work = measure(|| {
                let got = rt.block_on(backend.commit(candidate(true), key()));
                assert!(matches!(got, Err(Failure::Refused)), "{got:?}");
            });
            assert_eq!(work, none, "a commit guarding SLOT_NS");

            let work = measure(|| {
                let got = rt.block_on(backend.clock(DatasetId([0x77; 16])));
                assert!(matches!(got, Err(Failure::Refused)), "{got:?}");
            });
            assert_eq!(work, none, "a clock for another dataset");
        },
    );
}

/// What the code does with a resume: the loader counts the one call into the table entry (the chain's start);
/// each resume re-enters the image through its header's resume entry, driven by the host half's step loop, and
/// is not another crossing. A read whose chain parks on four NEEDs and is resumed four times is one crossing and
/// one store round trip, exactly as a read that never parks.
#[test]
fn work_tally_a_call_counts_once_however_often_it_is_resumed() {
    own_process(
        "work_tally_a_call_counts_once_however_often_it_is_resumed",
        || {
            const ADDRESSES: usize = 4;
            let one = Work {
                crossings: 1,
                store_round_trips: 1,
            };
            let rt = runtime();
            let store = opened(&rt, "resumed");
            let backend = &store.handle.backend;

            let work = measure(|| {
                let resumed = RESUMED.load(Ordering::Relaxed);
                let got = rt.block_on(backend.read(read(DATASET, ADDRESSES)));
                assert!(
                    matches!(&got, Ok(ReadResult::Values { values, .. })
                if values.len() == ADDRESSES && values.iter().all(Option::is_none)),
                    "{got:?}"
                );
                assert_eq!(
                    RESUMED.load(Ordering::Relaxed) - resumed,
                    ADDRESSES,
                    "the read's chain was resumed once per NEED"
                );
            });
            assert_eq!(work, one, "a read resumed {ADDRESSES} times");

            let work = measure(|| {
                let resumed = RESUMED.load(Ordering::Relaxed);
                let got = rt.block_on(backend.read(read(DATASET, 0)));
                assert!(got.is_ok(), "{got:?}");
                assert_eq!(RESUMED.load(Ordering::Relaxed), resumed, "never parked");
            });
            assert_eq!(work, one, "a read that never parks");
        },
    );
}

/// PERF-ANSWER-ONE-WALK: the host passes over a plane answer's records once. The envelope check, the plane
/// decode and the hand-over to core are one walk: a whole `request` answer (RESPOND, a header, BODY, END) is one
/// plane answer and one walk, judged exactly as `PlaneAdapter::finish` judges what the plane call shim returns.
#[test]
fn work_tally_a_plane_answer_is_walked_once() {
    own_process("work_tally_a_plane_answer_is_walked_once", || {
        use busbar_plugin_sdk::plane::{self as p, tag as t};
        use busbar_plugin_sdk::records::{tag as g, Reply, Writer};
        use busbar_plugin_sdk::types::Status;
        use busbar_ports::codec::fallback_usage::Declaration;

        use crate::adapters::plane::{judge, Call, PlaneDescribe};

        let mut answer = Reply::new();
        answer
            .put_pod(
                t::RESPOND,
                &p::Respond {
                    status: 200,
                    flags: 0,
                },
            )
            .expect("respond");
        answer
            .put_pair(g::PAIR, "content-type", b"application/json")
            .expect("a header");
        answer.put(t::BODY, b"{}").expect("body");
        answer.put(t::END, b"").expect("end");
        let describe = PlaneDescribe::default();
        let declaration = Declaration::new(0, &describe.usage_classes, &describe.attempt_classes)
            .expect("no usage declared");
        let mut items = 0usize;
        let before = Tally::now();
        judge(
            Status::OK,
            answer.as_bytes(),
            false,
            Call::Request,
            declaration,
            None,
            &mut |_| items += 1,
        )
        .expect("a whole answer");
        let done = Tally::now().since(before);
        assert_eq!(items, 4, "every item reached the sink once");
        assert_eq!(
            (done.plane_answers, done.plane_answer_walks),
            (1, 1),
            "one plane answer, walked once"
        );
    });
}

/// PERF-ANSWER-ONE-WALK, binding condition 3: the hold boundary. An answer of 32 items (all held) is one walk; one
/// of 33 is judged in one walk and decoded again into the sink: two walks, never three, and still one answer.
#[test]
fn work_tally_an_answer_past_the_hold_is_walked_twice_never_three_times() {
    own_process(
        "work_tally_an_answer_past_the_hold_is_walked_twice_never_three_times",
        || {
            use busbar_plugin_sdk::plane::{self as p, tag as t};
            use busbar_plugin_sdk::records::{tag as g, Reply, Writer};
            use busbar_plugin_sdk::types::Status;
            use busbar_ports::codec::fallback_usage::Declaration;

            use crate::adapters::plane::{judge, Call, PlaneDescribe};

            let describe = PlaneDescribe::default();
            for (held, walks) in [(32usize, 1u64), (33, 2)] {
                let mut answer = Reply::new();
                answer
                    .put_pod(
                        t::RESPOND,
                        &p::Respond {
                            status: 200,
                            flags: 0,
                        },
                    )
                    .expect("respond");
                for at in 0..held - 3 {
                    answer
                        .put_pair(g::PAIR, "x-pin", format!("{at}").as_bytes())
                        .expect("a header");
                }
                answer.put(t::BODY, b"{}").expect("body");
                answer.put(t::END, b"").expect("end");
                let declaration =
                    Declaration::new(0, &describe.usage_classes, &describe.attempt_classes)
                        .expect("no usage declared");
                let mut items = 0usize;
                let before = Tally::now();
                judge(
                    Status::OK,
                    answer.as_bytes(),
                    false,
                    Call::Request,
                    declaration,
                    None,
                    &mut |_| items += 1,
                )
                .expect("a whole answer");
                let done = Tally::now().since(before);
                assert_eq!(items, held, "{held}: every item reached the sink once");
                assert_eq!(
                    (done.plane_answers, done.plane_answer_walks),
                    (1, walks),
                    "{held} items: one plane answer, {walks} walk(s)"
                );
            }
        },
    );
}
