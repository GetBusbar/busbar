// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compaction of proven-dead nodes' rows (M10 CMP, dark), on the real in-memory Store with real
//! writers: boots register their nodes through `BootIdentity::take_node`, write their own rows,
//! and a successor closes a writer for good through `writer_takeover::take_over` (the production
//! permanently-closed transition). Fixtures count made-up units (widgets, gadgets).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Page, PersistenceBackend, Scan,
};

use super::*;
use crate::off_path::governance::persistence::node_cells::{
    family_index_put, node_cell_puts, read_bucket, read_metering, Counter, NODE_USAGE,
};
use crate::persistence::boot_identity::BootIdentity;
use crate::persistence::commit::NoEffectCause;
use crate::persistence::facade::WriterAuthority;

/// A second usage-layout row kind, standing in for step C2's correction rows (signed).
const CORRECTIONS: NamespaceId = NamespaceId(*b"test.nodecor.v1\0");
const BOTH: [NamespaceId; 2] = [NODE_USAGE, CORRECTIONS];
const WINDOW: u64 = 1_764_000_000;
/// The previous (history) window and the lifetime window.
const HISTORY: u64 = WINDOW - 86_400;
const LIFETIME: u64 = 0;
const ERA: &str = "era-widgets-2026-11-01";
const DAY: u64 = 20_416;

/// One recorded compaction send: its operation id, its fingerprint and its size.
type RecordedSend = ([u8; 16], [u8; 32], usize);

/// The real in-memory Store, with a yield before every scan page and commit (so a concurrent
/// reader's pages interleave with compaction commits), a record of every compaction send, and a
/// switch that loses the reply of the next compaction commit AFTER the Store applied it.
struct Recorder {
    inner: Arc<dyn PersistenceBackend>,
    lose_next: AtomicBool,
    sends: Mutex<Vec<RecordedSend>>,
}

fn compaction(candidate: &PreparedCandidate) -> bool {
    candidate.candidate().mutations.iter().any(
        |mutation| matches!(mutation, Mutation::Delete(at) if at.namespace != control::NAMESPACE.0),
    )
}

impl PersistenceBackend for Recorder {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.inner.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            self.inner.scan(request).await
        })
    }
    fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            tokio::task::yield_now().await;
            let compacts = compaction(&candidate);
            if compacts {
                let size = candidate_codec::encode(&candidate, usize::MAX, &crate::seal::lend())
                    .map_or(usize::MAX, |bytes| bytes.expose(&crate::seal::lend()).len());
                self.sends.lock().unwrap().push((
                    candidate.candidate().id.operation,
                    candidate.fingerprint(),
                    size,
                ));
            }
            let lose = compacts && self.lose_next.swap(false, Ordering::SeqCst);
            let decision = self.inner.commit(candidate, key).await;
            if lose && decision.is_ok() {
                return Err(Failure::Unknown);
            }
            decision
        })
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
}

/// One shared Store, a writer whose nodes will die, and a live compacting writer.
struct World {
    backend: Arc<Recorder>,
    dead: Arc<CoreStore>,
    dead_nodes: Vec<u64>,
    live: Arc<CoreStore>,
    live_node: u64,
}

async fn world(dead_count: usize) -> World {
    let backend = Arc::new(Recorder {
        inner: crate::real_store::native_backend().await,
        lose_next: AtomicBool::new(false),
        sends: Mutex::new(Vec::new()),
    });
    let shared: Arc<dyn PersistenceBackend> = backend.clone();
    let dead = crate::writer_takeover::started_over(shared.clone()).await;
    let registry = Arc::new(BootIdentity::new(dead.clone()).expect("registry opens"));
    let mut dead_nodes = Vec::new();
    for host in 0..dead_count {
        // One writer, one node per host: every restart of a host is a node like these.
        let node = registry
            .take_node(&format!("widget-host-{host}"))
            .await
            .expect("node taken")
            .id;
        dead_nodes.push(node);
    }
    let live = crate::writer_takeover::started_over(shared).await;
    let live_node = node_of(&live, "gadget-host").await;
    World {
        backend,
        dead,
        dead_nodes,
        live,
        live_node,
    }
}

async fn node_of(store: &Arc<CoreStore>, host: &str) -> u64 {
    Arc::new(BootIdentity::new(store.clone()).expect("registry opens"))
        .take_node(host)
        .await
        .expect("node taken")
        .id
}

/// Close `dead`'s writer for good, stamped by `live` (the production transition).
async fn kill(live: &CoreStore, dead: &CoreStore) -> WriterAuthority {
    let authority = dead.authority().expect("the writer's authority");
    crate::writer_takeover::take_over(live, authority)
        .await
        .expect("the successor closes the writer");
    authority
}

/// The closed writer row's bytes (`retired_through = admitted_through = u64::MAX`).
fn closed_writer() -> Vec<u8> {
    control::Writer {
        retired_through: u64::MAX,
        admitted_through: u64::MAX,
    }
    .encode()
    .unwrap()
    .to_vec()
}

/// Advance the dataset root's writer epoch past every running writer, the way a record-format
/// opening does it (startup.rs `open`): in one candidate, the root at epoch + 1, the manifest
/// naming a fresh registrar at that epoch, and the registrar's open writer row. No writer row is
/// closed: every writer of the old epoch is fenced by the root alone. Answers a writer started
/// at the new epoch.
async fn advance_root(world: &World) -> Arc<CoreStore> {
    use crate::persistence::startup::{manifest_address, Manifest};
    let store = &world.live;
    let mut values = read(store, vec![root_address(), manifest_address()])
        .await
        .unwrap()
        .into_iter();
    let root_bytes = values.next().flatten().expect("the dataset root");
    let manifest_bytes = values.next().flatten().expect("the manifest");
    let root = control::Dataset::decode(root_bytes.expose(&crate::seal::lend())).unwrap();
    let manifest = Manifest::decode(manifest_bytes.expose(&crate::seal::lend()))
        .expect("the manifest decodes");
    let epoch = root.writer_epoch + 1;
    let registrar = [0x7a; 16];
    let next = Manifest {
        registrar: WriterAuthority {
            writer_epoch: epoch,
            writer: registrar,
            execution_epoch: 1,
        },
        ..manifest
    };
    let advanced = control::Dataset {
        writer_epoch: epoch,
        ..root
    }
    .encode()
    .unwrap()
    .to_vec();
    let mut mutations = vec![
        Mutation::Put {
            address: root_address(),
            value: Secret::new(advanced),
        },
        Mutation::Put {
            address: manifest_address(),
            value: Secret::new(next.encode().to_vec()),
        },
    ];
    mutations.extend(
        control::writer_put(
            registrar,
            None,
            control::Writer {
                retired_through: 0,
                admitted_through: 1,
            },
        )
        .unwrap(),
    );
    let candidate = PreparedCandidate::new(Candidate {
        id: store.next_id().expect("the writer stamps"),
        codec: CANDIDATE_VERSION,
        predicates: vec![
            exact(root_address(), root_bytes),
            exact(manifest_address(), manifest_bytes),
            Predicate {
                address: writer_address(registrar),
                expected: ExpectedValue::Absent,
            },
        ],
        mutations,
        time: None,
        result: Secret::new(Vec::new()),
    })
    .expect("a valid root advance");
    let submission = store.submit(candidate).await.expect("admitted");
    assert!(
        matches!(submission.result, SubmitResult::Decided(ref decision) if matches!(**decision, Decision::Applied(_))),
        "the dataset root advances"
    );
    crate::writer_takeover::started_over(world.backend.clone()).await
}

fn unit(bucket: &str, window: u64, lane: &str, unit: &str, era: &str) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: lane.into(),
        counter: Counter::Unit(unit.into()),
        era: era.into(),
    }
}
fn requests(bucket: &str, window: u64, billable: bool, era: &str) -> UsageCell {
    UsageCell {
        bucket: bucket.into(),
        window,
        lane: String::new(),
        counter: if billable {
            Counter::BillableRequests
        } else {
            Counter::Requests
        },
        era: era.into(),
    }
}

/// Node `seed`'s usage: fractional units, dated and undated eras, the lifetime, history and
/// current windows, request counters.
fn usage(seed: u64) -> Vec<(UsageCell, i128)> {
    let s = i128::from(seed);
    let mut rows = Vec::new();
    for window in [LIFETIME, HISTORY, WINDOW] {
        rows.push((requests("widgets-team", window, false, ""), 3 + s));
        rows.push((requests("widgets-team", window, true, ERA), 1 + s));
        rows.push((
            unit("widgets-team", window, "widget-lane", "widgets", ""),
            1_500_000 + s,
        ));
        rows.push((
            unit("widgets-team", window, "widget-lane", "widgets", ERA),
            250_001 * s,
        ));
        rows.push((
            unit("gadgets-team", window, "gadget-lane", "gadgets", ""),
            1 + s,
        ));
    }
    rows.retain(|(_, delta)| *delta != 0);
    rows
}

/// Node `seed`'s correction rows (signed).
fn corrections(seed: u64) -> Vec<(UsageCell, i128)> {
    let s = i128::from(seed);
    vec![
        (
            unit("widgets-team", WINDOW, "widget-lane", "widgets", ""),
            -250_000 - s,
        ),
        (
            unit("widgets-team", LIFETIME, "widget-lane", "widgets", ERA),
            7 - s,
        ),
    ]
}

async fn apply(store: &CoreStore, mutations: Vec<Mutation>) {
    let candidate = PreparedCandidate::new(Candidate {
        id: store.next_id().expect("the writer stamps"),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .expect("a valid candidate");
    let submission = store.submit(candidate).await.expect("admitted");
    assert!(
        matches!(submission.result, SubmitResult::Decided(ref decision) if matches!(**decision, Decision::Applied(_))),
        "the node's own write applies"
    );
}

/// `node`'s own rows written by `store` (its own writer): usage through the production writer,
/// corrections as signed rows of the second kind with its partition index.
async fn write(
    store: &CoreStore,
    node: u64,
    usage: &[(UsageCell, i128)],
    corrections: &[(UsageCell, i128)],
) {
    if !usage.is_empty() {
        let write = node_cell_puts(
            node,
            usage.iter().map(|(cell, delta)| (cell, *delta)),
            &BTreeMap::new(),
        )
        .expect("own rows");
        apply(store, write.mutations).await;
    }
    if !corrections.is_empty() {
        let mut mutations = Vec::new();
        let mut times = BTreeSet::new();
        for (cell, total) in corrections {
            mutations.push(node_cells::family_put(CORRECTIONS, cell, node, *total).unwrap());
            times.insert(cell.window);
        }
        for time in times {
            mutations.push(family_index_put(CORRECTIONS, time).unwrap());
        }
        apply(store, mutations).await;
    }
}

type Cells = BTreeMap<([u8; 16], UsageCell), BTreeMap<u64, i128>>;

/// Every row of `families`, per (family, cell) and node.
async fn rows(store: &CoreStore, families: &[NamespaceId]) -> Cells {
    let mut out = Cells::new();
    for family in families {
        for time in node_cells::family_times(store, *family).await.unwrap() {
            for row in node_cells::family_rows::<UsageCell>(store, *family, time)
                .await
                .unwrap()
            {
                out.entry((family.0, row.cell))
                    .or_default()
                    .insert(row.node, row.total);
            }
        }
    }
    out
}

/// The sum of every (family, cell).
fn sums(cells: &Cells) -> BTreeMap<([u8; 16], UsageCell), i128> {
    cells
        .iter()
        .map(|(key, nodes)| (key.clone(), nodes.values().sum::<i128>()))
        .filter(|(_, sum)| *sum != 0)
        .collect()
}

/// Rows of `nodes` per (family, cell).
fn rows_of(cells: &Cells, nodes: &[u64]) -> BTreeMap<([u8; 16], UsageCell), usize> {
    cells
        .iter()
        .map(|(key, held)| {
            (
                key.clone(),
                held.keys().filter(|node| nodes.contains(node)).count(),
            )
        })
        .collect()
}

/// A world whose dead writer's nodes each wrote both kinds, and whose live node wrote too.
async fn populated(dead_count: usize) -> World {
    let world = world(dead_count).await;
    for (seed, node) in world.dead_nodes.iter().enumerate() {
        let seed = seed as u64 + 1;
        write(&world.dead, *node, &usage(seed), &corrections(seed)).await;
    }
    write(&world.live, world.live_node, &usage(100), &corrections(100)).await;
    kill(&world.live, &world.dead).await;
    world
}

#[tokio::test]
async fn the_death_proof_is_the_closed_writer_row_and_the_node_s_own_assignment() {
    let world = world(2).await;
    let node = world.dead_nodes[0];
    write(&world.dead, node, &usage(1), &[]).await;
    // Alive: registered, writer open. Silent from here on, it is still not dead.
    assert!(prove(&world.live, node).await.unwrap().is_none());
    assert!(prove(&world.live, world.live_node).await.unwrap().is_none());
    // Never registered: no assignment row, never proven.
    assert!(prove(&world.live, 0x5157_1d9e_7000_0001)
        .await
        .unwrap()
        .is_none());

    let authority = kill(&world.live, &world.dead).await;
    let proof = prove(&world.live, node)
        .await
        .unwrap()
        .expect("a node of a permanently closed writer is proven dead");
    let closed = control::Writer {
        retired_through: u64::MAX,
        admitted_through: u64::MAX,
    }
    .encode()
    .unwrap()
    .to_vec();
    let expected = [
        (id_address(node).unwrap(), None),
        (owner_address(node), None),
        (writer_address(authority.writer), Some(closed)),
    ];
    assert_eq!(proof.rows.len(), expected.len());
    for ((at, read), (address, bytes)) in proof.rows.iter().zip(expected) {
        assert!(*at == address, "the proof rows, in order");
        match (read, bytes) {
            (Some(value), Some(bytes)) => {
                assert_eq!(value.expose(&crate::seal::lend()), &bytes);
            }
            (Some(value), None) => {
                // The assignment names this node and its writer.
                let raw = value.expose(&crate::seal::lend());
                assert_eq!(
                    parse_assignment(node, raw),
                    Some((authority.writer_epoch, authority.writer))
                );
            }
            // This node never wrote a journal line: its owner row is absent and must stay so.
            (None, None) => assert!(address == owner_address(node)),
            _ => panic!("unexpected proof predicate"),
        }
    }
    // The store itself refuses that writer from now on: a dead node cannot write again.
    let late = PreparedCandidate::new(Candidate {
        id: world.dead.next_id().expect("ids are local"),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: node_cell_puts(node, [(&usage(1)[0].0, 1i128)], &BTreeMap::new())
            .unwrap()
            .mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .unwrap();
    let (submission, cause) = world.dead.submit_traced(late).await.unwrap();
    assert!(
        matches!(submission.result, SubmitResult::NoEffect(Failure::Refused))
            && cause == Some(NoEffectCause::Fenced),
        "a late write of the dead node is fenced"
    );
    // A node of a live writer stays unproven after the other writer died.
    assert!(prove(&world.live, world.live_node).await.unwrap().is_none());
}

#[tokio::test]
async fn compaction_keeps_every_sum_and_leaves_one_dead_row_per_cell() {
    let world = populated(4).await;
    let before = rows(&world.live, &BOTH).await;
    assert_eq!(rows_of(&before, &world.dead_nodes).values().max(), Some(&4));

    let mut compactor = Compactor::new(&world.live, None);
    let done = compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    assert!(done.chunks >= 1 && done.rows_deleted > 0 && !done.contended);

    let after = rows(&world.live, &BOTH).await;
    assert_eq!(
        sums(&after),
        sums(&before),
        "every (kind, cell) sums exactly as before"
    );
    // Both kinds, every window (lifetime, history, current), every era: one dead row left.
    for (key, count) in rows_of(&after, &world.dead_nodes) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
    for window in [LIFETIME, HISTORY, WINDOW] {
        assert!(after
            .keys()
            .any(|(family, cell)| *family == NODE_USAGE.0 && cell.window == window));
    }
    assert!(after.keys().any(|(family, _)| *family == CORRECTIONS.0));
    // The live node's rows are untouched, and the anchor is the lowest dead node.
    let anchor = *world.dead_nodes.iter().min().unwrap();
    for (key, nodes) in &before {
        let kept = after.get(key).and_then(|held| held.get(&world.live_node));
        assert_eq!(kept, nodes.get(&world.live_node));
        let dead: i128 = world
            .dead_nodes
            .iter()
            .filter_map(|node| nodes.get(node))
            .sum();
        let folded = after.get(key).and_then(|held| held.get(&anchor)).copied();
        assert_eq!(folded.unwrap_or(0), dead);
    }
    // The readers' own sums agree, plain and dated.
    let read = read_bucket(&world.live, "widgets-team", WINDOW)
        .await
        .unwrap();
    let cell = unit("widgets-team", WINDOW, "widget-lane", "widgets", "");
    let expected: i128 = (1..=4).map(|s| 1_500_000 + s).sum::<i128>() + 1_500_100;
    assert_eq!(read.sum().unwrap()[&cell], expected);
    // A second run finds nothing left to fold.
    let again = compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    assert_eq!(again, Compacted::default());
}

#[tokio::test]
async fn a_node_that_is_not_proven_dead_is_never_compacted() {
    let world = world(2).await;
    let silent = crate::writer_takeover::started_over(world.backend.clone()).await;
    let silent_node = node_of(&silent, "silent-host").await;
    for (seed, node) in world.dead_nodes.iter().enumerate() {
        write(&world.dead, *node, &usage(seed as u64 + 1), &corrections(1)).await;
    }
    write(&silent, silent_node, &usage(7), &corrections(7)).await;
    write(&world.live, world.live_node, &usage(8), &[]).await;
    // A node that was never registered (no assignment row) also holds rows.
    write(&world.live, 0x5157_1d9e_7000_0001, &usage(9), &[]).await;
    // The dead writer's nodes are NOT dead yet: its writer row is open, however silent it is.
    let before = rows(&world.live, &BOTH).await;
    let mut compactor = Compactor::new(&world.live, None);
    let done = compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    assert_eq!(done, Compacted::default());
    assert!(rows(&world.live, &BOTH).await == before, "nothing moved");

    // Once that writer is closed, only its nodes fold; the silent, live and unregistered stay.
    kill(&world.live, &world.dead).await;
    compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    let after = rows(&world.live, &BOTH).await;
    assert_eq!(sums(&after), sums(&before));
    for (key, nodes) in &before {
        for keep in [silent_node, world.live_node, 0x5157_1d9e_7000_0001] {
            let kept = after.get(key).and_then(|held| held.get(&keep));
            assert_eq!(kept, nodes.get(&keep), "{key:?} node {keep}");
        }
    }
}

/// Fact 3's other branch: no writer row is closed, but the dataset root's writer epoch has passed
/// the epoch the nodes were taken at. The root alone proves them dead, and the candidate carries
/// the root, exactly as read, as the predicate of that fact.
#[tokio::test]
async fn a_node_whose_writer_epoch_the_root_has_passed_is_proven_dead_by_the_root() {
    let world = world(2).await;
    for (seed, node) in world.dead_nodes.iter().enumerate() {
        let seed = seed as u64 + 1;
        write(&world.dead, *node, &usage(seed), &corrections(seed)).await;
    }
    write(&world.live, world.live_node, &usage(100), &corrections(100)).await;
    let before = rows(&world.live, &BOTH).await;
    let mut all = world.dead_nodes.clone();
    all.push(world.live_node);
    // Both writers open, the root at their epoch: nothing is proven.
    for node in &all {
        assert!(prove(&world.live, *node).await.unwrap().is_none());
    }
    let old = world.dead.authority().expect("the old writer's authority");
    let fresh = advance_root(&world).await;
    assert!(fresh.authority().expect("the new writer").writer_epoch > old.writer_epoch);

    for node in &all {
        let proof = prove(&fresh, *node)
            .await
            .unwrap()
            .expect("a node of a writer epoch the root has passed is proven dead");
        let addresses: Vec<&Address> = proof.rows.iter().map(|(at, _)| at).collect();
        assert!(
            addresses
                == [
                    &id_address(*node).unwrap(),
                    &owner_address(*node),
                    &root_address()
                ],
            "the proof is the assignment, the owner row and the root (no writer row)"
        );
        let root = proof.rows[2].1.as_ref().expect("the root as read");
        let root = control::Dataset::decode(root.expose(&crate::seal::lend())).unwrap();
        assert!(root.writer_epoch > old.writer_epoch);
    }
    // Neither old writer row is closed: the root is what proves them.
    for writer in [old.writer, world.live.authority().unwrap().writer] {
        let row = read(&fresh, vec![writer_address(writer)])
            .await
            .unwrap()
            .pop()
            .flatten()
            .expect("the old writer row");
        assert!(row.expose(&crate::seal::lend()) != &closed_writer());
    }
    // The store itself fences the old writers from now on.
    let late = PreparedCandidate::new(Candidate {
        id: world.dead.next_id().expect("ids are local"),
        codec: CANDIDATE_VERSION,
        predicates: Vec::new(),
        mutations: node_cell_puts(
            world.dead_nodes[0],
            [(&usage(1)[0].0, 1i128)],
            &BTreeMap::new(),
        )
        .unwrap()
        .mutations,
        time: None,
        result: Secret::new(vec![0]),
    })
    .unwrap();
    let (submission, cause) = world.dead.submit_traced(late).await.unwrap();
    assert!(
        matches!(submission.result, SubmitResult::NoEffect(Failure::Refused))
            && cause == Some(NoEffectCause::Fenced),
        "a late write of a node of the passed epoch is fenced"
    );

    // The candidate guards the root exactly as read; the run folds every node exactly.
    let (seen, proofs) = observe::<UsageCell>(&fresh, &BOTH, WINDOW).await.unwrap();
    let planned = plan(&fresh, &seen, &proofs, STORE_REQUEST_BOUND)
        .unwrap()
        .expect("a fold of the passed epoch's nodes");
    assert!(planned
        .candidate
        .candidate()
        .predicates
        .iter()
        .any(|predicate| {
            predicate.address == root_address()
                && matches!(predicate.expected, ExpectedValue::Exact(_))
        }));
    let mut compactor = Compactor::new(&fresh, None);
    let done = compactor.compact_usage(&fresh, &BOTH).await.unwrap();
    assert!(done.chunks >= 1 && done.rows_deleted > 0);
    let after = rows(&fresh, &BOTH).await;
    assert_eq!(sums(&after), sums(&before), "every sum is unchanged");
    for (key, count) in rows_of(&after, &all) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
}

/// `O@0` bytes naming `authority`'s writer (`journal.rs` `owner_bytes`).
fn owner_row(authority: WriterAuthority) -> Vec<u8> {
    [
        OWNER_MAGIC.as_slice(),
        &authority.writer_epoch.to_le_bytes(),
        &authority.writer,
    ]
    .concat()
}

/// Plan the next chunk at `WINDOW` from a fresh observation.
async fn plan_now(store: &CoreStore) -> Plan {
    let (seen, proofs) = observe::<UsageCell>(store, &BOTH, WINDOW).await.unwrap();
    plan(store, &seen, &proofs, STORE_REQUEST_BOUND)
        .unwrap()
        .expect("a fold of the dead nodes")
}

/// The expected value `planned` guards `at` with, if any.
fn guarded<'a>(planned: &'a Plan, at: &Address) -> Option<&'a ExpectedValue> {
    planned
        .candidate
        .candidate()
        .predicates
        .iter()
        .find(|predicate| predicate.address == *at)
        .map(|predicate| &predicate.expected)
}

/// Submit `planned` and assert it conflicted and moved nothing.
async fn conflicts(world: &World, planned: Plan, before: &Cells) {
    let submission = world
        .live
        .submit(planned.candidate)
        .await
        .expect("admitted");
    assert!(
        matches!(submission.result, SubmitResult::Decided(ref decision) if matches!(**decision, Decision::ConditionConflict)),
        "a death fact that changed fails the candidate"
    );
    assert!(rows(&world.live, &BOTH).await == *before, "nothing moved");
}

/// M10-DEATH-PROOF: ALL THREE stored facts are predicates of the compaction candidate, so the
/// death is re-checked atomically with the fold: (1) the assignment `id:<n>` exactly as read,
/// (2) the journal owner row `O@0`: Absent when absent (it must stay absent), Exact when it names
/// the node's own writer, (3) the closed writer row exactly. A fact that changes between plan and
/// commit (either owner case) makes the candidate conflict and move nothing; the next plan judges
/// the node afresh.
#[tokio::test]
async fn every_death_fact_is_a_predicate_of_the_compaction_candidate() {
    let world = populated(4).await;
    let dead = world.dead.authority().expect("the dead writer's authority");
    let live = world.live.authority().expect("the live writer's authority");
    // Node 1's journal is owned by its own (now closed) writer: its O@0 row names that writer.
    let (absent, owned) = (world.dead_nodes[0], world.dead_nodes[1]);
    apply(
        &world.live,
        vec![Mutation::Put {
            address: owner_address(owned),
            value: Secret::new(owner_row(dead)),
        }],
    )
    .await;
    let before = rows(&world.live, &BOTH).await;

    let planned = plan_now(&world.live).await;
    for node in &world.dead_nodes {
        match guarded(&planned, &id_address(*node).unwrap()) {
            Some(ExpectedValue::Exact(value)) => assert_eq!(
                parse_assignment(*node, value.expose(&crate::seal::lend())),
                Some((dead.writer_epoch, dead.writer)),
                "fact 1: the node's assignment to its writer"
            ),
            _ => panic!("fact 1 is not an Exact predicate of the candidate"),
        }
        match guarded(&planned, &owner_address(*node)) {
            Some(ExpectedValue::Exact(value)) if *node == owned => assert_eq!(
                value.expose(&crate::seal::lend()),
                &owner_row(dead),
                "fact 2: the owner row naming the node's own writer, exactly"
            ),
            Some(ExpectedValue::Absent) if *node != owned => {}
            _ => panic!("fact 2 is not the right predicate of the candidate"),
        }
    }
    match guarded(&planned, &writer_address(dead.writer)) {
        Some(ExpectedValue::Exact(value)) => assert_eq!(
            value.expose(&crate::seal::lend()),
            &closed_writer(),
            "fact 3: the writer row is closed for good"
        ),
        _ => panic!("fact 3 is not an Exact predicate of the candidate"),
    }

    // Fact 2, Absent case, changes between plan and commit: an absent owner row appears naming
    // another writer (a cold custody transfer). The candidate conflicts and moves nothing.
    apply(
        &world.live,
        vec![Mutation::Put {
            address: owner_address(absent),
            value: Secret::new(owner_row(live)),
        }],
    )
    .await;
    conflicts(&world, planned, &before).await;
    assert!(prove(&world.live, absent).await.unwrap().is_none());

    // Fact 2, Exact case: planned afresh, the owned node's row is guarded Exact; it changes to
    // name another writer before the commit. The candidate conflicts and moves nothing.
    let planned = plan_now(&world.live).await;
    assert!(matches!(
        guarded(&planned, &owner_address(owned)),
        Some(ExpectedValue::Exact(_))
    ));
    apply(
        &world.live,
        vec![Mutation::Put {
            address: owner_address(owned),
            value: Secret::new(owner_row(live)),
        }],
    )
    .await;
    conflicts(&world, planned, &before).await;
    assert!(prove(&world.live, owned).await.unwrap().is_none());

    // Only the nodes still proven fold; the two whose journal moved are untouched.
    let mut compactor = Compactor::new(&world.live, None);
    compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    let after = rows(&world.live, &BOTH).await;
    assert_eq!(sums(&after), sums(&before), "every sum is unchanged");
    for (key, nodes) in &before {
        for moved in [absent, owned] {
            let kept = after.get(key).and_then(|held| held.get(&moved));
            assert_eq!(
                kept,
                nodes.get(&moved),
                "{key:?}: the unproven node {moved} is untouched"
            );
        }
    }
    let others: Vec<u64> = world.dead_nodes[2..].to_vec();
    for (key, count) in rows_of(&after, &others) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
}

#[tokio::test]
async fn two_compactors_race_and_exactly_one_wins_with_nothing_doubled() {
    let world = populated(3).await;
    let other = crate::writer_takeover::started_over(world.backend.clone()).await;
    let before = rows(&world.live, &BOTH).await;

    // Two compactors plan from the SAME observation: exactly one candidate applies.
    let (seen, proofs) = observe::<UsageCell>(&world.live, &BOTH, WINDOW)
        .await
        .unwrap();
    let mine = plan(&world.live, &seen, &proofs, STORE_REQUEST_BOUND)
        .unwrap()
        .unwrap();
    let theirs = plan(&other, &seen, &proofs, STORE_REQUEST_BOUND)
        .unwrap()
        .unwrap();
    let (a, b) = tokio::join!(
        world.live.submit(mine.candidate),
        other.submit(theirs.candidate)
    );
    let outcomes = [a.unwrap().result, b.unwrap().result];
    let applied = outcomes
        .iter()
        .filter(|result| matches!(result, SubmitResult::Decided(d) if matches!(**d, Decision::Applied(_))))
        .count();
    let conflicted = outcomes
        .iter()
        .filter(|result| matches!(result, SubmitResult::Decided(d) if matches!(**d, Decision::ConditionConflict)))
        .count();
    assert_eq!(
        (applied, conflicted),
        (1, 1),
        "one wins, the other changes nothing"
    );
    assert_eq!(sums(&rows(&world.live, &BOTH).await), sums(&before));

    // Two whole runs at once, over every window and both kinds: still exact.
    let mut first = Compactor::new(&world.live, Some(4096));
    let mut second = Compactor::new(&other, Some(4096));
    let (x, y) = tokio::join!(
        first.compact_usage(&world.live, &BOTH),
        second.compact_usage(&other, &BOTH)
    );
    x.unwrap();
    y.unwrap();
    // A contended run leaves the rest to the next run, never a wrong count.
    first.compact_usage(&world.live, &BOTH).await.unwrap();
    let after = rows(&world.live, &BOTH).await;
    assert_eq!(sums(&after), sums(&before), "nothing doubled, nothing lost");
    for (key, count) in rows_of(&after, &world.dead_nodes) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
}

#[tokio::test]
async fn a_crash_between_chunks_leaves_an_exact_state_and_a_rerun_completes() {
    let world = populated(6).await;
    let before = sums(&rows(&world.live, &BOTH).await);
    let bound = 2048;
    let mut steps = 0u32;
    loop {
        // A process that dies after one chunk: a fresh compactor each time.
        let mut once = Compactor {
            bound,
            retained: None,
            max_chunks: Some(1),
        };
        let done = once.compact_usage(&world.live, &BOTH).await.unwrap();
        assert_eq!(
            sums(&rows(&world.live, &BOTH).await),
            before,
            "exact after chunk {steps}"
        );
        if done.chunks == 0 {
            break;
        }
        steps += 1;
        assert!(steps < 10_000, "compaction terminates");
    }
    assert!(steps > 3, "the bound split the work into {steps} chunks");
    let sends = world.backend.sends.lock().unwrap().clone();
    assert!(!sends.is_empty());
    for (_, _, size) in sends {
        assert!(
            size <= bound,
            "a chunk of {size} bytes passed the {bound}-byte bound"
        );
    }
    let after = rows(&world.live, &BOTH).await;
    for (key, count) in rows_of(&after, &world.dead_nodes) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
}

#[tokio::test]
async fn an_uncertain_outcome_redrives_the_identical_candidate() {
    let world = populated(3).await;
    let before = sums(&rows(&world.live, &BOTH).await);
    world.backend.lose_next.store(true, Ordering::SeqCst);
    let mut compactor = Compactor::new(&world.live, None);
    let done = compactor.compact_usage(&world.live, &BOTH).await.unwrap();
    assert!(done.chunks >= 1);
    let sends = world.backend.sends.lock().unwrap().clone();
    let (operation, fingerprint, _) = sends[0];
    let same = sends
        .iter()
        .filter(|(op, _, _)| *op == operation)
        .collect::<Vec<_>>();
    assert!(same.len() >= 2, "the lost reply's attempt was sent again");
    assert!(
        same.iter().all(|(_, print, _)| *print == fingerprint),
        "the re-drive is the identical candidate"
    );
    assert_eq!(
        sums(&rows(&world.live, &BOTH).await),
        before,
        "applied once"
    );
}

/// RACE (money): a reader summing one bucket-window concurrently with compaction never sees a
/// doubled or a missing count. The Store yields before every scan page and commit, so reader
/// pages and compaction chunks interleave; a read that loses its pinned generation retries.
#[tokio::test]
async fn a_reader_summing_concurrently_never_sees_a_doubled_or_missing_count() {
    let world = world(12).await;
    // Per node: 48 widget cells (a multi-page read of the widgets bucket) and 2 gadget cells (a
    // single-page read, atomic by construction, so the reader completes sums mid-compaction).
    let many = |seed: u64| {
        let s = i128::from(seed);
        let mut rows = Vec::new();
        for lane in 0..48u64 {
            rows.push((
                unit(
                    "widgets-team",
                    WINDOW,
                    &format!("lane-{lane:02}"),
                    "widgets",
                    "",
                ),
                1_000_001 * s + i128::from(lane),
            ));
        }
        rows.push((
            unit("gadgets-team", WINDOW, "gadget-lane", "gadgets", ""),
            250_001 * s,
        ));
        rows.push((requests("gadgets-team", WINDOW, false, ""), s));
        rows
    };
    for (seed, node) in world.dead_nodes.iter().enumerate() {
        write(
            &world.dead,
            *node,
            &many(seed as u64 + 1),
            &corrections(seed as u64 + 1),
        )
        .await;
    }
    write(&world.live, world.live_node, &many(100), &[]).await;
    kill(&world.live, &world.dead).await;
    let expected = read_bucket(&world.live, "widgets-team", WINDOW)
        .await
        .unwrap()
        .sum()
        .unwrap();
    let expected_gadgets = read_bucket(&world.live, "gadgets-team", WINDOW)
        .await
        .unwrap()
        .sum()
        .unwrap();
    let expected_corrections = sums(&rows(&world.live, &[CORRECTIONS]).await);
    assert!(expected.len() >= 48 && expected_gadgets.len() == 2);

    let done = AtomicBool::new(false);
    let reader = async {
        let mut exact = 0u32;
        while !done.load(Ordering::SeqCst) {
            // Multi-page: a read that loses its pinned generation errs and is retried; a read that
            // completes is exact.
            if let Ok(read) = read_bucket(&world.live, "widgets-team", WINDOW).await {
                assert_eq!(read.sum().unwrap(), expected, "a reader saw a wrong total");
            }
            let read = read_bucket(&world.live, "gadgets-team", WINDOW)
                .await
                .expect("a single-page read is atomic");
            assert_eq!(
                read.sum().unwrap(),
                expected_gadgets,
                "a reader saw a wrong total"
            );
            exact += 1;
            let mut corrected = Cells::new();
            let mut whole = true;
            for time in [WINDOW, LIFETIME] {
                match node_cells::family_rows::<UsageCell>(&world.live, CORRECTIONS, time).await {
                    Ok(found) => {
                        for row in found {
                            corrected
                                .entry((CORRECTIONS.0, row.cell))
                                .or_default()
                                .insert(row.node, row.total);
                        }
                    }
                    Err(_) => whole = false,
                }
            }
            if whole {
                assert_eq!(sums(&corrected), expected_corrections);
            }
            tokio::task::yield_now().await;
        }
        exact
    };
    let compaction = async {
        let mut chunks = 0u64;
        loop {
            let mut step = Compactor {
                bound: 4096,
                retained: None,
                max_chunks: Some(1),
            };
            let out = step.compact_usage(&world.live, &BOTH).await.unwrap();
            if out.chunks == 0 {
                break;
            }
            chunks += out.chunks;
            tokio::task::yield_now().await;
        }
        done.store(true, Ordering::SeqCst);
        chunks
    };
    let (exact, chunks) = tokio::join!(reader, compaction);
    assert!(chunks > 3, "compaction took {chunks} chunks");
    assert!(
        exact > 0,
        "the reader completed exact sums during compaction"
    );
    let after = rows(&world.live, &BOTH).await;
    for (key, count) in rows_of(&after, &world.dead_nodes) {
        assert!(count <= 1, "{key:?} keeps {count} dead rows");
    }
    assert_eq!(
        read_bucket(&world.live, "widgets-team", WINDOW)
            .await
            .unwrap()
            .sum()
            .unwrap(),
        expected
    );
}

#[tokio::test]
async fn metering_rows_of_dead_nodes_compact_exactly() {
    let world = world(3).await;
    let cell = |unit: &str| MeterCell {
        day: DAY,
        key_id: "key-widgets".into(),
        lane: "widget-lane".into(),
        provider: "widget-works".into(),
        priced_from_ms: 7,
        key_group_at_use: "group-a".into(),
        pricing_version: "v1".into(),
        counter: Counter::Unit(unit.into()),
    };
    let (widgets, gadgets) = (cell("widgets"), cell("gadgets"));
    for (seed, node) in world.dead_nodes.iter().enumerate() {
        let s = seed as i128 + 1;
        let write = node_cell_puts(
            *node,
            [(&widgets, 1_500_000 * s), (&gadgets, 1 + s)],
            &BTreeMap::new(),
        )
        .unwrap();
        apply(&world.dead, write.mutations).await;
    }
    kill(&world.live, &world.dead).await;
    let before = read_metering(&world.live, DAY).await.unwrap();
    let mut compactor = Compactor::new(&world.live, None);
    let done = compactor.compact_metering(&world.live).await.unwrap();
    assert_eq!(done.rows_deleted, 4, "two of three rows per cell fold away");
    let after = read_metering(&world.live, DAY).await.unwrap();
    assert_eq!(after.sum().unwrap(), before.sum().unwrap());
    assert_eq!(after.nodes().len(), 1);
    // Usage-layout compaction refuses the metering family.
    assert!(compactor
        .compact_usage(&world.live, &[NODE_METERING])
        .await
        .is_err());
}

/// A store whose host `scan_bytes` allows more than the request bound, so the bound alone decides.
async fn wide_store() -> Arc<CoreStore> {
    let mut startup = crate::persistence::startup::Startup::new(
        crate::real_store::native_backend().await,
        crate::persistence::facade::Limits {
            pending_operations: 1024,
            conflict_retries: 8,
            scan_items: 128,
            scan_bytes: 32 * 1024 * 1024,
        },
        true,
    )
    .expect("valid native test storage authority");
    loop {
        use crate::persistence::startup::Progress;
        match startup.advance().await.expect("native storage startup") {
            Progress::Advanced => {}
            Progress::Admitted => break,
            other => panic!("test startup did not admit: {other:?}"),
        }
    }
    startup.store().expect("admitted core store")
}

/// The compactor's request bound is 16 MiB: a store declaring exactly that (or nothing) gets 16 MiB, a store
/// declaring one byte more is capped to 16 MiB, one byte less is honoured.
#[tokio::test]
async fn store_request_bound_admits_n_and_refuses_n_plus_one() {
    assert_eq!(STORE_REQUEST_BOUND, 16 * 1024 * 1024);
    assert_eq!(STORE_REQUEST_BOUND, 16_777_216);
    let store = wide_store().await;
    assert_eq!(Compactor::new(&store, None).bound, 16_777_216);
    assert_eq!(Compactor::new(&store, Some(16_777_216)).bound, 16_777_216);
    assert_eq!(Compactor::new(&store, Some(16_777_217)).bound, 16_777_216);
    assert_eq!(Compactor::new(&store, Some(16_777_215)).bound, 16_777_215);
}
