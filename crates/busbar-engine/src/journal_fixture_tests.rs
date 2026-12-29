// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A store for the engine's own tests: an Ephemeral `kind: store` linked through the host as a shipped one is, its
//! rows in memory. It evaluates every commit (predicates, then mutations, whole or not at all), replays a sent
//! attempt's verdict, and fails on demand: [`Kept::lose`] applies a commit and withholds that many answers,
//! [`Kept::reads`] says which of the next reads fail, [`Kept::gate`] holds one commit until the test lets it go. Its
//! `scan` returns stored rows matching namespace, prefix, and continuation.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::kinds::store::plumbing::{decode_commit, holds, CommitSlot};
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Out, Records, Reply, Writer};
use busbar_plugin_sdk::store as wire;
use busbar_plugin_sdk::Store;

use crate::audit::lock;
use crate::store::CoreStore;

const AUTHORITY: [u8; 16] = [3; 16];
const OBSERVED_AT: u64 = 1_800_000_000;

type Gate = (mpsc::Sender<()>, mpsc::Receiver<()>);
type ScanHook = Box<dyn FnMut(&mut Kept) + Send>;
type CommitHook = Box<dyn FnMut(&[Vec<u8>]) -> Option<Result<u32, Fail>> + Send>;

/// What one store holds, and what it is told to do next.
#[derive(Default)]
pub(crate) struct Kept {
    pub(crate) opens: usize,
    pub(crate) rows: BTreeMap<([u8; 16], Vec<u8>), Vec<u8>>,
    pub(crate) generation: u64,
    pub(crate) page_cap: Option<usize>,
    pub(crate) on_scan: Option<ScanHook>,
    pub(crate) stale_scans: usize,
    pub(crate) first_page_scans: usize,
    verdicts: BTreeMap<(u32, u64), u32>,
    /// Commit answers still to withhold (a commit is sent three times before it is given up).
    pub(crate) lose: u32,
    /// Asked first of every commit, with the keys it writes: `Some` is the answer, and nothing is applied.
    pub(crate) on_commit: Option<CommitHook>,
    /// Whether each of the next reads fails, the next one first.
    pub(crate) reads: VecDeque<bool>,
    /// Runs during every read.
    pub(crate) on_read: Option<Box<dyn FnMut() + Send>>,
    /// The next commit says it arrived, then waits.
    gate: Option<Gate>,
}

impl Kept {
    /// Holds the next commit: the test hears it arrive, then lets it go.
    pub(crate) fn hold(&mut self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let ((arrived, hear), (go, wait)) = (mpsc::channel(), mpsc::channel());
        self.gate = Some((arrived, wait));
        (hear, go)
    }

    /// Counts every read made from here on.
    pub(crate) fn count_reads(&mut self) -> Arc<AtomicUsize> {
        let reads = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&reads);
        self.on_read = Some(Box::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        reads
    }
}

pub(crate) type Held = Arc<Mutex<Kept>>;

static ALL: Mutex<BTreeMap<Vec<u8>, Held>> = Mutex::new(BTreeMap::new());

/// `LASTING`: it says that its rows outlive the process, as a store on disk does.
struct Fixture<const MAX_OUT: u64 = { 16 << 20 }, const LASTING: bool = false>(Held);

fn down() -> Fail {
    Fail::failed_because(failed::F_UNAVAILABLE, "the fixture store was told to fail")
}

impl<const MAX_OUT: u64, const LASTING: bool> Open for Fixture<MAX_OUT, LASTING> {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let held = config.with(|id| lock(&ALL).get(id).cloned());
        held.map(|held| {
            lock(&held).opens += 1;
            Self(held)
        })
        .ok_or_else(down)
    }

    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.max_out(MAX_OUT);
        let ephemeral = if LASTING { 0 } else { wire::FB_EPHEMERAL };
        d.facts(ephemeral | wire::FB_ATOMIC_COMMIT);
    }
}

impl<const MAX_OUT: u64, const LASTING: bool> Fixture<MAX_OUT, LASTING> {
    fn evaluate(&self, request: &[u8]) -> Result<u32, Fail> {
        let commit = decode_commit(Records::new(request)).map_err(|_| down())?;
        let mut kept = lock(&self.0);
        if let Some(hook) = kept.on_commit.as_mut() {
            let keys: Vec<Vec<u8>> = commit.mutations.iter().map(|m| m.key.to_vec()).collect();
            if let Some(answer) = hook(&keys) {
                return answer;
            }
        }
        let apply = |kept: &mut Kept| {
            let held = commit.predicates.iter().all(|c| {
                let row = kept.rows.get(&(c.namespace, c.key.to_vec()));
                holds(c.tag, c.expected, row.map(Vec::as_slice))
            });
            if held {
                for m in &commit.mutations {
                    let at = (m.namespace, m.key.to_vec());
                    if m.tag == wire::MUTATION_PUT {
                        kept.rows.insert(at, m.value.to_vec());
                    } else {
                        kept.rows.remove(&at);
                    }
                }
                if !commit.mutations.is_empty() {
                    kept.generation = kept.generation.saturating_add(1);
                }
                wire::COMMIT_APPLIED
            } else {
                wire::COMMIT_CONDITION_CONFLICT
            }
        };
        let code = match commit.head.slot {
            CommitSlot::Slotted { slot, seq } => {
                let code = match kept.verdicts.get(&(slot, seq)) {
                    Some(code) => *code,
                    None => apply(&mut kept),
                };
                kept.verdicts.insert((slot, seq), code);
                code
            }
            CommitSlot::SelfFenced => apply(&mut kept),
        };
        if kept.lose > 0 {
            kept.lose -= 1;
            return Err(down());
        }
        Ok(code)
    }
}

impl<const MAX_OUT: u64, const LASTING: bool> Store for Fixture<MAX_OUT, LASTING> {
    async fn read(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut kept = lock(&self.0);
        if let Some(hook) = kept.on_read.as_mut() {
            hook();
        }
        if kept.reads.pop_front().unwrap_or(false) {
            return Err(down());
        }
        let mut reply = Reply::new();
        let done = wire::ReadDone {
            code: wire::READ_VALUES,
            _r: 0,
            observed_at: OBSERVED_AT,
            authority: AUTHORITY,
        };
        reply.put_pod(wire::tag::READ_DONE, &done)?;
        req.with(|request| -> Result<(), Fail> {
            for rec in Records::new(request).flatten() {
                if rec.tag != wire::tag::ADDRESS {
                    continue;
                }
                let (at, key) = rec.pod_tail::<wire::AddressRec>()?;
                let row = kept.rows.get(&(at.namespace, key.to_vec()));
                let found = wire::ValueRec {
                    found: u32::from(row.is_some()),
                    _r: 0,
                };
                let value = row.map_or(&[][..], Vec::as_slice);
                reply.put_pod_tail(wire::tag::VALUE, &found, value)?;
            }
            Ok(())
        })?;
        Ok(reply)
    }

    async fn scan(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let mut kept = lock(&self.0);
        let (ns, prefix, after, mut limit, flags, req_gen) = req.with(|request| {
            let (mut ns, mut prefix, mut after, mut limit, mut flags, mut req_gen) =
                ([0u8; 16], Vec::new(), None, 0usize, 0u32, 0u64);
            for rec in Records::new(request).flatten() {
                match rec.tag {
                    wire::tag::SCAN_HEAD => {
                        if let Ok(h) = rec.pod::<wire::ScanHead>() {
                            ns = h.namespace;
                            limit = usize::try_from(h.max_rows).unwrap_or(0);
                            flags = h.flags;
                            req_gen = h.generation;
                        }
                    }
                    wire::tag::SCAN_PREFIX => prefix = rec.body.to_vec(),
                    wire::tag::SCAN_AFTER => after = Some(rec.body.to_vec()),
                    _ => {}
                }
            }
            (ns, prefix, after, limit, flags, req_gen)
        });
        if after.is_none() {
            kept.first_page_scans = kept.first_page_scans.saturating_add(1);
        } else if let Some(mut cb) = kept.on_scan.take() {
            cb(&mut kept);
        }
        if (flags & wire::SCAN_FLAG_GENERATION) != 0
            && (flags & wire::SCAN_FLAG_ALLOW_CHANGE) == 0
            && req_gen != kept.generation
        {
            kept.stale_scans = kept.stale_scans.saturating_add(1);
            let mut reply = Reply::new();
            let done = wire::ScanDone {
                code: wire::SCAN_STALE,
                continuation: wire::SCAN_EXHAUSTED,
                generation: kept.generation,
            };
            reply.put_pod(wire::tag::SCAN_DONE, &done)?;
            return Ok(reply);
        }
        if let Some(cap) = kept.page_cap {
            limit = if limit == 0 { cap } else { limit.min(cap) };
        }
        let matched: Vec<(&[u8], &[u8])> = kept
            .rows
            .iter()
            .filter(|((row_ns, key), _)| {
                *row_ns == ns
                    && key.starts_with(&prefix)
                    && after.as_deref().is_none_or(|a| key.as_slice() > a)
            })
            .map(|((_, k), v)| (k.as_slice(), v.as_slice()))
            .collect();
        let truncated = limit > 0 && matched.len() > limit;
        let page = if truncated {
            &matched[..limit]
        } else {
            matched.as_slice()
        };
        let mut reply = Reply::new();
        let done = wire::ScanDone {
            code: wire::SCAN_PAGE,
            continuation: if truncated {
                wire::SCAN_CONTINUE
            } else {
                wire::SCAN_EXHAUSTED
            },
            generation: kept.generation,
        };
        reply.put_pod(wire::tag::SCAN_DONE, &done)?;
        for (key, val) in page {
            let head = wire::RowRec {
                key_len: u32::try_from(key.len()).unwrap_or(u32::MAX),
                _r: 0,
            };
            let mut tail = Vec::with_capacity(key.len() + val.len());
            tail.extend_from_slice(key);
            tail.extend_from_slice(val);
            reply.put_pod_tail(wire::tag::ROW, &head, &tail)?;
        }
        if truncated {
            if let Some((last_key, _)) = page.last() {
                reply.put_parts(wire::tag::NEXT, &[last_key])?;
            }
        }
        Ok(reply)
    }

    async fn commit(&self, _h: &'static Host, cand: ChainBytes) -> Result<Reply, Fail> {
        let gate = lock(&self.0).gate.take();
        if let Some((arrived, wait)) = gate {
            let _ = arrived.send(());
            let _ = wait.recv();
        }
        let code = cand.with(|request| self.evaluate(request))?;
        let mut reply = Reply::new();
        let done = wire::Committed {
            code,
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
            dataset: [1; 16],
            atomic_domain: [2; 16],
            clock_authority: AUTHORITY,
            physical_version: 1,
            durability: if LASTING {
                wire::DUR_LOCAL
            } else {
                wire::DUR_EPHEMERAL
            },
        };
        out.put_pod(wire::tag::INFO, &info)?;
        Ok(())
    }
}

busbar_plugin_sdk::plugin!(Store, Fixture, name: "engine-fixture-store");

mod undersized {
    busbar_plugin_sdk::plugin!(Store, super::Fixture<{ (256 << 10) - 1 }>, name: "engine-undersized-store");
}

mod minimum {
    busbar_plugin_sdk::plugin!(Store, super::Fixture<{ 256 << 10 }>, name: "engine-minimum-store");
}

mod lasting {
    busbar_plugin_sdk::plugin!(Store, super::Fixture<{ 16 << 20 }, true>, name: "engine-lasting-store");
}

/// A fresh empty store named `id` (one name per test), and its rows.
pub(crate) fn store(id: &str) -> (Arc<CoreStore>, Held) {
    let (opened, held) = store_with(id, &PLUGIN);
    (opened.expect("the fixture opens"), held)
}

/// Like [`store`], but one that says its rows outlive the process.
pub(crate) fn lasting_store(id: &str) -> Arc<CoreStore> {
    let (opened, _held) = store_with(id, &lasting::PLUGIN);
    opened.expect("the fixture opens")
}

pub(crate) fn bounded_store(id: &str, admitted: bool) -> (Result<Arc<CoreStore>, String>, Held) {
    store_with(
        id,
        if admitted {
            &minimum::PLUGIN
        } else {
            &undersized::PLUGIN
        },
    )
}

fn store_with(
    id: &str,
    plugin: &'static busbar_plugin_sdk::ffi::LinkedPlugin,
) -> (Result<Arc<CoreStore>, String>, Held) {
    let settings = format!(r#"{{"id":"{id}"}}"#);
    let held = Held::default();
    lock(&ALL).insert(settings.clone().into_bytes(), Arc::clone(&held));
    let linked = busbar_host::Linked {
        alias: "engine-fixture-store",
        plugin,
    };
    let image = busbar_host::admit(linked, 0).expect("the fixture is admitted");
    let accept = busbar_host::egress::Accept::default();
    let opened = busbar_host::store::Store::open(&image, settings.as_bytes(), accept);
    let store = opened
        .map_err(|why| why.to_string())
        .and_then(|opened| CoreStore::new(opened).map_err(|why| format!("{why:?}")))
        .map(Arc::new);
    (store, held)
}

/// `task` run to its end on a runtime of its own.
pub(crate) fn run<T>(task: impl std::future::Future<Output = T>) -> T {
    busbar_host::carriers::complete(task).expect("a runtime")
}
