// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Single-ask FFI call-count regression tests for Store (S1-S8) and Hook (H1-H2) host paths.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_config::Approval;
use busbar_host::egress::Accept;
use busbar_host::kinds::Transport;
use busbar_host::needs::{Directory as _, Opening};
use busbar_plugin_sdk::auth as a;
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::ffi::KindCode;
use busbar_plugin_sdk::hook::{self, Verdict as HookVerdict};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::driver::{Driver, NeedRow};
use busbar_plugin_sdk::host_side::needs::{
    ConnId, DirNeed, FetchNeed, NeedErr, NeedOut, Needs, OpenNeed, RecordNeed, TlsMode,
};
use busbar_plugin_sdk::host_side::{BufQueues, CallStack, Caller};
use busbar_plugin_sdk::kinds::store::plumbing::{decode_commit, holds, CommitSlot};
use busbar_plugin_sdk::need::{api as sdk_need, dir, ChainBytes};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Records, Reply, Writer as _};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::types::Bytes;
use busbar_plugin_sdk::{Auth, Hook, Store};

use crate::audit::lock;
use crate::connections::{Connections, Ids};
use crate::directory::{EngineDirectory, HoldSet, ProvisioningPolicy};
use crate::hooks::{HookRuntime, RouteView};
use crate::records::Records as PlaneRecords;
use crate::store::{host_claim_replay, Claim, CoreStore, PluginRecords};
use crate::trust::TrustBook;

const AUTHORITY: [u8; 16] = [5; 16];
const OBSERVED_AT: u64 = 1_800_000_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    reads: u64,
    scans: u64,
    commits: u64,
    clocks: u64,
}

struct State {
    rows: BTreeMap<([u8; 16], Vec<u8>), Vec<u8>>,
    verdicts: BTreeMap<(u32, u64), u32>,
    now: u64,
    counts: Counts,
}

impl Default for State {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            verdicts: BTreeMap::new(),
            now: OBSERVED_AT,
            counts: Counts::default(),
        }
    }
}

type Held = Arc<Mutex<State>>;

static STORES: Mutex<BTreeMap<Vec<u8>, Held>> = Mutex::new(BTreeMap::new());

struct CountingStore(Held);

fn down() -> Fail {
    Fail::failed_because(failed::F_UNAVAILABLE, "counting fixture unavailable")
}

fn time_ok(g: wire::TimeGuard, now: u64) -> bool {
    if g.flags & wire::TIME_NOT_BEFORE != 0 && now < g.not_before {
        return false;
    }
    if g.flags & wire::TIME_BEFORE != 0 && now >= g.before {
        return false;
    }
    true
}

impl Open for CountingStore {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let held = config.with(|id| lock(&STORES).get(id).cloned());
        held.map(Self).ok_or_else(down)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.facts(wire::FB_EPHEMERAL | wire::FB_ATOMIC_COMMIT);
    }
}

impl Store for CountingStore {
    async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut st = lock(&self.0);
        st.counts.reads += 1;
        let now = st.now;
        let mut reply = Reply::new();
        let guard = req.with(|request| {
            Records::new(request)
                .flatten()
                .find(|r| r.tag == wire::tag::READ_HEAD)
                .and_then(|r| r.pod::<wire::ReadHead>().ok())
                .map(|h| h.guard)
        });
        if guard.is_some_and(|g| !time_ok(g, now)) {
            let done = wire::ReadDone {
                code: wire::READ_TIME_GUARD_FAILED,
                _r: 0,
                observed_at: now,
                authority: AUTHORITY,
            };
            reply.put_pod(wire::tag::READ_DONE, &done)?;
            return Ok(reply);
        }
        let done = wire::ReadDone {
            code: wire::READ_VALUES,
            _r: 0,
            observed_at: now,
            authority: AUTHORITY,
        };
        reply.put_pod(wire::tag::READ_DONE, &done)?;
        req.with(|request| -> Result<(), Fail> {
            for rec in Records::new(request).flatten() {
                if rec.tag != wire::tag::ADDRESS {
                    continue;
                }
                let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
                let row = st.rows.get(&(at.namespace, key.to_vec()));
                let found = wire::ValueRec {
                    found: u32::from(row.is_some()),
                    _r: 0,
                };
                reply.put_pod_tail(wire::tag::VALUE, &found, row.map_or(&[][..], Vec::as_slice))?;
            }
            Ok(())
        })?;
        Ok(reply)
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut st = lock(&self.0);
        st.counts.scans += 1;
        let (ns, prefix, after) = req.with(|request| {
            let (mut ns, mut prefix, mut after) = ([0u8; 16], Vec::new(), None);
            for rec in Records::new(request).flatten() {
                match rec.tag {
                    wire::tag::SCAN_HEAD => {
                        if let Ok(h) = rec.pod::<wire::ScanHead>() {
                            ns = h.namespace;
                        }
                    }
                    wire::tag::SCAN_PREFIX => rec.body.clone_into(&mut prefix),
                    wire::tag::SCAN_AFTER => after = Some(rec.body.to_vec()),
                    _ => {}
                }
            }
            (ns, prefix, after)
        });
        let mut reply = Reply::new();
        let done = wire::ScanDone {
            code: wire::SCAN_PAGE,
            continuation: wire::SCAN_EXHAUSTED,
            generation: 0,
        };
        reply.put_pod(wire::tag::SCAN_DONE, &done)?;
        for ((row_ns, key), val) in &st.rows {
            if *row_ns != ns
                || !key.starts_with(&prefix)
                || after.as_deref().is_some_and(|a| key.as_slice() <= a)
            {
                continue;
            }
            let head = wire::RowRec {
                key_len: u32::try_from(key.len()).unwrap_or(u32::MAX),
                _r: 0,
            };
            let mut tail = Vec::with_capacity(key.len() + val.len());
            tail.extend_from_slice(key);
            tail.extend_from_slice(val);
            reply.put_pod_tail(wire::tag::ROW, &head, &tail)?;
        }
        Ok(reply)
    }

    async fn commit(&self, _h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let (code, now) = cand.with(|request| -> Result<(u32, u64), Fail> {
            let commit = decode_commit(Records::new(request)).map_err(|_| down())?;
            let CommitSlot::Slotted { slot, seq } = commit.head.slot else {
                return Err(down());
            };
            let mut st = lock(&self.0);
            st.counts.commits += 1;
            let now = st.now;
            let code = match st.verdicts.get(&(slot, seq)) {
                Some(code) => *code,
                None if !time_ok(commit.head.guard, now) => wire::COMMIT_TIME_GUARD_FAILED,
                None => {
                    let ok = commit.predicates.iter().all(|c| {
                        let row = st.rows.get(&(c.namespace, c.key.to_vec()));
                        holds(c.tag, c.expected, row.map(Vec::as_slice))
                    });
                    if ok {
                        for m in &commit.mutations {
                            let at = (m.namespace, m.key.to_vec());
                            if m.tag == wire::MUTATION_PUT {
                                st.rows.insert(at, m.value.to_vec());
                            } else {
                                st.rows.remove(&at);
                            }
                        }
                        wire::COMMIT_APPLIED
                    } else {
                        wire::COMMIT_CONDITION_CONFLICT
                    }
                }
            };
            st.verdicts.insert((slot, seq), code);
            Ok((code, now))
        })?;
        let mut reply = Reply::new();
        let done = wire::Committed {
            code,
            _r: 0,
            observed_at: now,
            authority: AUTHORITY,
        };
        reply.put_pod(wire::tag::COMMITTED, &done)?;
        Ok(reply)
    }

    async fn clock(&self, _h: &'static Host, _dataset: ChainBytes) -> Result<Reply, Fail> {
        let mut st = lock(&self.0);
        st.counts.clocks += 1;
        let now = st.now;
        let mut reply = Reply::new();
        let clock = wire::ClockRec {
            observed_at: now,
            authority: AUTHORITY,
        };
        reply.put_pod(wire::tag::CLOCK, &clock)?;
        Ok(reply)
    }

    fn info(&self, _h: &Host, out: &mut Out<'_>) -> Result<(), Fail> {
        let info = wire::InfoRec {
            dataset: [11; 16],
            atomic_domain: [12; 16],
            clock_authority: AUTHORITY,
            physical_version: 1,
            durability: wire::DUR_EPHEMERAL,
        };
        out.put_pod(wire::tag::INFO, &info)?;
        Ok(())
    }
}

mod counting_store_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Store, CountingStore, name: "single-ask-counting-store");
}

fn counting_store(id: &str) -> (Arc<CoreStore>, Held) {
    let settings = format!(r#"{{"id":"{id}"}}"#);
    let held = Held::default();
    lock(&STORES).insert(settings.clone().into_bytes(), Arc::clone(&held));
    let linked = busbar_host::Linked {
        alias: "single-ask-counting-store",
        plugin: &counting_store_fx::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("admit counting store");
    let opened = busbar_host::store::Store::open(&image, settings.as_bytes(), Accept::default())
        .expect("open counting store");
    (Arc::new(CoreStore::new(opened).expect("core store")), held)
}

fn take_counts(held: &Held) -> Counts {
    let mut st = lock(held);
    let c = st.counts;
    st.counts = Counts::default();
    c
}

/// A counting store of its own, and how many reads it took since that was last asked.
pub(crate) fn reads_counted(id: &str) -> (Arc<CoreStore>, impl Fn() -> u64) {
    let (core, held) = counting_store(id);
    (core, move || take_counts(&held).reads)
}

fn run<T>(fut: impl std::future::Future<Output = T>) -> T {
    busbar_host::carriers::complete(fut).expect("runtime")
}

#[test]
fn s1_plugin_records_get_uses_one_read_and_zero_clocks() {
    let (core, held) = counting_store("s1-get");
    let recs = PluginRecords::new(core, None);
    run(async {
        let _ = take_counts(&held);
        assert!(recs
            .get(("p", "i"), None, b"missing", false)
            .await
            .expect("get")
            .is_none());
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 0,
                clocks: 0
            },
            "missing PluginRecords::get must take 1 read and 0 clock calls"
        );
        recs.write(("p", "i"), None, b"k1", Some((b"v1", 60, false)))
            .await
            .expect("put");
        let _ = take_counts(&held);
        let got = recs
            .get(("p", "i"), None, b"k1", false)
            .await
            .expect("get")
            .expect("present");
        assert_eq!(got.as_slice(), b"v1");
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 0,
                clocks: 0
            },
            "live PluginRecords::get must reuse M_READ observed_at with 0 clock calls"
        );
    });
}

#[test]
fn s2_plugin_records_write_and_claim_avoid_redundant_clock() {
    let (core, held) = counting_store("s2-commit");
    let recs = PluginRecords::new(core, None);
    run(async {
        let _ = take_counts(&held);
        recs.write(("p", "i"), None, b"no-ttl", Some((b"val", 0, false)))
            .await
            .expect("put");
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "unconditional ttl_s=0 PUT must make 1 commit and 0 clock calls"
        );
        recs.write(("p", "i"), None, b"no-ttl", None)
            .await
            .expect("del");
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "unconditional DELETE must make 1 commit and 0 clock calls"
        );
        assert!(recs
            .claim(("p", "i"), b"c1", b"owner", 60, false)
            .await
            .expect("claim"));
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "predicated CLAIM must reuse M_READ observed_at with 0 clock calls"
        );
    });
}

#[test]
fn s3_plugin_records_list_avoids_clock_without_finite_ttl() {
    let (core, held) = counting_store("s3-list");
    let recs = PluginRecords::new(core, None);
    run(async {
        let _ = take_counts(&held);
        assert!(recs
            .list(("p", "i"), None, b"k/", 10)
            .await
            .expect("list empty")
            .is_empty());
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 1,
                commits: 0,
                clocks: 0
            },
            "empty list scan must make 0 clock calls"
        );
        recs.write(("p", "i"), None, b"k/1", Some((b"a", 0, false)))
            .await
            .expect("put 1");
        recs.write(("p", "i"), None, b"k/2", Some((b"b", 0, false)))
            .await
            .expect("put 2");
        let _ = take_counts(&held);
        let hits = recs.list(("p", "i"), None, b"k/", 10).await.expect("list");
        assert_eq!(hits.len(), 2);
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 1,
                commits: 0,
                clocks: 0
            },
            "list scan over ttl_s=0 rows must make 0 clock calls"
        );
    });
}

#[test]
fn s4_redeem_and_host_claim_replay_use_single_commit_fast_path() {
    let (core, held) = counting_store("s4-redeem");
    run(async {
        let _ = take_counts(&held);
        let first = core
            .redeem("owner", "kind", "tok-fresh", OBSERVED_AT + 60, &[])
            .await
            .expect("redeem");
        assert_eq!(first, Claim::Claimed);
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "uncontended CoreStore::redeem must take 1 commit and 0 reads"
        );
        let replay = core
            .redeem("owner", "kind", "tok-fresh", OBSERVED_AT + 60, &[])
            .await
            .expect("replay");
        assert_eq!(replay, Claim::AlreadyClaimed);
        let expired = core
            .redeem("owner", "kind", "tok-expired", OBSERVED_AT - 1, &[])
            .await
            .expect("expired");
        assert_eq!(expired, Claim::Expired);

        let _ = take_counts(&held);
        let d1 = [1u8; 32];
        assert!(
            host_claim_replay(&core, d1, OBSERVED_AT, OBSERVED_AT + 60, Vec::new())
                .await
                .expect("claim d1")
        );
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "uncontended host_claim_replay must take 1 commit and 0 reads"
        );
        assert!(
            !host_claim_replay(&core, d1, OBSERVED_AT, OBSERVED_AT + 60, Vec::new())
                .await
                .expect("replay d1")
        );

        let exp = vec![([2u8; 32], 10), ([3u8; 32], 11), ([4u8; 32], 12)];
        let _ = take_counts(&held);
        assert!(
            host_claim_replay(&core, [5u8; 32], OBSERVED_AT, OBSERVED_AT + 60, exp)
                .await
                .expect("claim with expired")
        );
        let c = take_counts(&held);
        assert_eq!(
            c.reads, 0,
            "uncontended claim with expired sweep takes 0 reads"
        );
        assert!(
            c.commits <= 2,
            "expired sweep must batch into at most 1 extra commit, got {}",
            c.commits
        );
    });
}

#[test]
fn s5_append_core_pieces_batches_exact_lookups_into_one_read() {
    let (core, held) = counting_store("s5-lookup-batch");
    let precs = Arc::new(PluginRecords::new(core, None));
    let records = PlaneRecords::in_store(precs, "plane", "inst");
    run(async {
        assert!(records.put(0, 0, b"a", b"1", None).await);
        assert!(records.put(0, 0, b"b", b"2", None).await);
        assert!(records.put(0, 0, b"c", b"3", None).await);
        let _ = take_counts(&held);
        let mut lookups = vec![
            (0u32, 1u32, b"a".to_vec()),
            (0u32, 1u32, b"b".to_vec()),
            (0u32, 1u32, b"c".to_vec()),
        ];
        let mut committed = Vec::new();
        let mut entitles = Vec::new();
        let mut pieces = Vec::new();
        crate::exchange::append_core_pieces(
            (&records, "plane"),
            None,
            None,
            (&mut lookups, &mut committed, &mut entitles),
            &mut pieces,
        )
        .await
        .expect("append");
        assert_eq!(pieces.len(), 1);
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 0,
                clocks: 0
            },
            "3 exact LOOKUPs must collapse to 1 M_READ and 0 M_CLOCK calls"
        );
    });
}

struct DirNeeds(Arc<EngineDirectory>);

impl Needs for DirNeeds {
    async fn open(
        &self,
        _: &Caller<'_>,
        _: OpenNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn starttls(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: TlsMode<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn write(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: &[u8],
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn read(
        &self,
        _: &Caller<'_>,
        _: ConnId,
        _: u32,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn close(&self, _: &Caller<'_>, _: ConnId, _: bool) {}
    async fn fetch(
        &self,
        _: &Caller<'_>,
        _: FetchNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn secret(&self, _: &Caller<'_>, _: u32, _: &mut NeedOut<'_>) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn record(
        &self,
        _: &Caller<'_>,
        _: RecordNeed<'_>,
        _: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        Err(NeedErr::Denied)
    }
    async fn directory(
        &self,
        cx: &Caller<'_>,
        n: DirNeed<'_>,
        res: &mut NeedOut<'_>,
    ) -> Result<(), NeedErr> {
        self.0.apply(cx, n, res).await
    }
    fn release(&self, _: &Caller<'_>) {}
}

static DIR_HELD: Mutex<Option<Held>> = Mutex::new(None);
static DIR_RESULTS: Mutex<Vec<(&'static str, Counts)>> = Mutex::new(Vec::new());

struct DirDriver;

impl Open for DirDriver {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.methods(a::M_REFRESH);
        d.facts(a::FB_PROVISION);
        d.schema(r#"{"type":"object"}"#);
    }
}

impl Auth for DirDriver {
    async fn refresh(&self, _h: &'static Host) -> Result<Reply, Fail> {
        let held = lock(&DIR_HELD).clone().expect("held store");
        let _ = take_counts(&held);
        let cnt = sdk_need::directory(sdk_need::Dir::Count {
            kind: dir::SUBJECT,
            scope: "",
        })
        .await
        .expect("count");
        assert_eq!(cnt.code, dir::OK);
        lock(&DIR_RESULTS).push(("count", take_counts(&held)));

        let created = sdk_need::directory(sdk_need::Dir::Create {
            kind: dir::SUBJECT,
            state: dir::STATE_ACTIVE,
            pull: false,
            document: b"{}",
            indexes: &[("userName", b"alice"), ("externalId", b"ext-1")],
        })
        .await
        .expect("create");
        assert_eq!(created.code, dir::OK);
        lock(&DIR_RESULTS).push(("create", take_counts(&held)));

        let applied = sdk_need::directory(sdk_need::Dir::Apply {
            kind: dir::SUBJECT,
            id: &created.id,
            expected_version: 1,
            apply: dir::APPLY_STATE | dir::APPLY_INDEXES,
            state: dir::STATE_INACTIVE,
            document: b"",
            indexes: &[("userName", b"alice2"), ("externalId", b"ext-2")],
            add: &[],
            remove: &[],
            replace: &[],
        })
        .await
        .expect("apply");
        assert_eq!(applied.code, dir::OK);
        lock(&DIR_RESULTS).push(("apply", take_counts(&held)));

        let deleted = sdk_need::directory(sdk_need::Dir::Delete {
            kind: dir::SUBJECT,
            id: &created.id,
            expected_version: 2,
        })
        .await
        .expect("delete");
        assert_eq!(deleted.code, dir::OK);
        lock(&DIR_RESULTS).push(("delete", take_counts(&held)));

        Ok(Reply::new())
    }
}

mod dir_driver_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Auth, DirDriver, name: "single-ask-dir-driver");
}

#[test]
fn s6_engine_directory_batches_reads_per_operation() {
    let (core, held) = counting_store("s6-directory");
    let mut policies = HashMap::new();
    policies.insert(
        Box::<str>::from("scim"),
        ProvisioningPolicy {
            guard_max_deprovisions: 10,
            guard_window_s: 3600,
            ..ProvisioningPolicy::default()
        },
    );
    let dir = Arc::new(EngineDirectory::new(
        core,
        policies,
        Arc::new(HoldSet::default()),
    ));
    *lock(&DIR_HELD) = Some(Arc::clone(&held));
    lock(&DIR_RESULTS).clear();
    let img = busbar_host::admit(
        busbar_host::Linked {
            alias: "single-ask-dir-driver",
            plugin: &dir_driver_fx::PLUGIN,
        },
        0,
    )
    .expect("admit dir driver");
    let (inst, _) = img
        .open::<a::Marker>("scim", b"{}", None, Accept::default())
        .expect("open dir driver");
    let proxy = a::Proxy::bind(Arc::clone(&inst)).expect("auth proxy");
    let needs = DirNeeds(dir);
    let caller = Caller {
        plugin: &inst.identity,
        kind: KindCode::Auth,
        name: &inst.name,
        instance: inst.id,
        slot: inst.slot,
        chain: 1,
        deadline: Instant::now() + Duration::from_secs(10),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: inst.limits,
    };
    let mut driver =
        Driver::new(&needs, caller).with_row(NeedRow::of(KindCode::Auth, false).with_directory());
    run(async {
        proxy
            .refresh(
                &mut driver,
                BufQueues::global().acquire(busbar_host::image::OUT_MAX),
            )
            .await
            .expect("refresh dir driver");
    });
    let results: BTreeMap<&'static str, Counts> = lock(&DIR_RESULTS).drain(..).collect();
    assert_eq!(
        results["count"].reads, 1,
        "op_count(SUBJECT) must batch count + active into 1 read: {:?}",
        results["count"]
    );
    assert_eq!(
        results["create"].reads, 1,
        "op_create with 2 indexes must batch into 1 read: {:?}",
        results["create"]
    );
    assert_eq!(
        results["apply"].reads, 2,
        "op_apply with state + 2 new indexes must take at most 2 batched reads (state batch + add_ikeys batch): {:?}",
        results["apply"]
    );
    assert_eq!(
        results["delete"].reads, 1,
        "op_delete must batch entity + count + active + guard into 1 read: {:?}",
        results["delete"]
    );
}

#[test]
fn s7_trust_book_flush_batches_owed_rows_into_one_commit() {
    let (core, held) = counting_store("s7-trust-flush");
    let pin = format!("sha256:{}", busbar_plugin_sdk::codec::hex_lower(&[1u8; 32]));
    let approval = Approval {
        root: None,
        mechanism: Some("jws_issuer_key".to_owned()),
        fingerprint: None,
        items: vec![
            ("t1".to_owned(), pin.clone()),
            ("t2".to_owned(), pin.clone()),
            ("t3".to_owned(), pin),
        ],
    };
    let book = TrustBook::labelled("a2a", &[("p1".to_owned(), approval)]);
    book.attach(&core);
    // Sight drifted digests for all 3 approved items to queue 3 demotion ruling rows.
    book.sight(
        "p1",
        None,
        &[("t1", [9u8; 32]), ("t2", [9u8; 32]), ("t3", [9u8; 32])],
    );
    run(async {
        let _ = take_counts(&held);
        book.flush().await;
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 0,
                scans: 0,
                commits: 1,
                clocks: 0
            },
            "TrustBook::flush must batch all 3 owed rows into 1 store commit"
        );
    });
}

#[test]
fn s8_connections_challenges_spent_batches_epoch_and_slots() {
    let (core, held) = counting_store("s8-connections");
    let records = Arc::new(PluginRecords::new(core, Some(&[7; 32])));
    let conns = Connections::new(
        records,
        &[9; 32],
        "https://busbar.example",
        Vec::new(),
        BTreeSet::new(),
    )
    .expect("connections");
    let ids: Ids<'_> = ("plane", "inst", "alice", "up");
    let ch = "Bearer error=\"insufficient_scope\", scope=\"tools:write\"";
    run(async {
        let _ = take_counts(&held);
        assert_eq!(conns.challenges_spent(ids, ch, false).await, Some(false));
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 0,
                clocks: 0
            },
            "challenges_spent(claim=false) must batch epoch + all 3 slots into 1 read and 0 clocks"
        );
        // Spend 2 slots, then verify read-only check still takes 1 batched read.
        assert_eq!(conns.challenges_spent(ids, ch, true).await, Some(false));
        assert_eq!(conns.challenges_spent(ids, ch, true).await, Some(false));
        let _ = take_counts(&held);
        assert_eq!(conns.challenges_spent(ids, ch, false).await, Some(false));
        assert_eq!(
            take_counts(&held),
            Counts {
                reads: 1,
                scans: 0,
                commits: 0,
                clocks: 0
            },
            "challenges_spent(claim=false) with 2 slots spent must still take 1 read"
        );
    });
}

struct DummyTransport;

impl Open for DummyTransport {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
}

impl busbar_plugin_sdk::Transport for DummyTransport {
    type Session = DummyTransport;
    fn begin(
        &self,
        _h: &Host,
        _conn: &busbar_plugin_sdk::transport::ConnInfo<'_>,
        _out: &mut Out<'_>,
    ) -> Result<Self::Session, Fail> {
        Ok(DummyTransport)
    }
}

mod dummy_transport_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Transport, DummyTransport, name: "single-ask-dummy-transport");
}

static RW_ONLY_CALLS: AtomicU64 = AtomicU64::new(0);
static WORD_HOOK_CALLS: AtomicU64 = AtomicU64::new(0);

struct RewriteOnlyHook;

impl Open for RewriteOnlyHook {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        points[..4].copy_from_slice(&(1u32 << hook::POINT_REWRITE).to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
    }
}

impl Hook for RewriteOnlyHook {
    fn on(&self, _h: &Host, _point: u32, _view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        RW_ONLY_CALLS.fetch_add(1, Ordering::Relaxed);
        out.put_pod(
            hook::tag::VERDICT,
            &HookVerdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .map_err(Fail::from)
    }
}

mod rw_only_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, RewriteOnlyHook, name: "single-ask-rw-only");
}

struct WordHook;

impl Open for WordHook {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        let mut points = [0u8; 8];
        points[..4].copy_from_slice(&(1u32 << hook::POINT_ROUTE).to_le_bytes());
        d.schema(r#"{"type":"object"}"#);
        d.methods(hook::M_ON);
        d.item(hook::tag::D_POINTS, &points);
        d.item(hook::tag::D_WORD, b"customrank");
    }
}

impl Hook for WordHook {
    fn on(&self, _h: &Host, _point: u32, _view: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        WORD_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
        out.put_pod(
            hook::tag::VERDICT,
            &HookVerdict {
                verb: hook::VERB_ABSTAIN,
                reject_status: 0,
            },
        )
        .map_err(Fail::from)
    }
}

mod word_hook_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Hook, WordHook, name: "single-ask-word-hook");
}

#[test]
fn h1_h2_rank_route_skips_rewrite_only_and_dedupes_word_hook() {
    RW_ONLY_CALLS.store(0, Ordering::Relaxed);
    WORD_HOOK_CALLS.store(0, Ordering::Relaxed);
    let t_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "single-ask-dummy-transport",
            plugin: &dummy_transport_fx::PLUGIN,
        },
        0,
    )
    .expect("admit dummy transport");
    let rw_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "single-ask-rw-only",
            plugin: &rw_only_fx::PLUGIN,
        },
        1,
    )
    .expect("admit rw hook");
    let word_img = busbar_host::admit(
        busbar_host::Linked {
            alias: "single-ask-word-hook",
            plugin: &word_hook_fx::PLUGIN,
        },
        2,
    )
    .expect("admit word hook");
    let yaml = "\
config_version: 1
auth:
  chain: [anonymous]
hooks:
  rw_only:
    module: single-ask-rw-only
    kind: gate
    grant: rw
    stages: [route]
  custom_rank:
    module: single-ask-word-hook
    kind: gate
    stages: [route]
";
    let settled = busbar_config::load::read(yaml).expect("config");
    let transport = Arc::new(Transport::open(&t_img, "listen").expect("open transport"));
    let opening = Opening::new(transport, Arc::new(settled.outbound.clone()), None);
    let rt = HookRuntime::open(&[rw_img, word_img], &settled, &opening, None).expect("hooks open");
    let rv = RouteView {
        candidates: &[],
        signals: &[],
        content: None,
        project_facts: &[],
        project_fields: &[],
        child: None,
        group: None,
        skip_gates: None,
        identity: None,
        order: &[],
    };
    let mut eligible = Vec::new();
    run(async {
        rt.rank_route(
            (Some("customrank"), &["rw_only", "custom_rank"]),
            &rv,
            &mut eligible,
        )
        .await
        .expect("rank_route");
    });
    assert_eq!(
        RW_ONLY_CALLS.load(Ordering::Relaxed),
        0,
        "H1: rewrite-only hook must not be invoked at POINT_ROUTE"
    );
    assert_eq!(
        WORD_HOOK_CALLS.load(Ordering::Relaxed),
        1,
        "H2: configured D_WORD hook attached at route stage must be invoked once, not twice"
    );
}
