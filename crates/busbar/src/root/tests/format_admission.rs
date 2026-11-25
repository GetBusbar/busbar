// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #319 r4 §5 and §13 ("production root S6 reachability"): through the gateway's own admission
//! path, an older record format reaches the conversion before ordinary admission, every row is
//! converted, the final publication admits ordinarily, and a process of the old epoch is fenced.
//! The production 1 -> 2 manifest step leaves every row as it was.

use busbar_contract::persistence::{witness, NamespaceId};
use busbar_contract::secure::SecureVec;
use busbar_migrate::records::{Candidate, Committed, RecordStore};

use super::{Store, AUDIT_NS};

const DATA_NS: NamespaceId = NamespaceId(*b"test.format319\0\0");

/// A runtime that drives the store while the test thread blocks, as the boot's runtime drives it
/// while the conversion runs on a blocking thread.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn format_zero_is_refused_before_any_write() {
    exercise_conversion(0);
}

#[test]
fn format_one_reopens_through_production_boot_with_its_original_rows() {
    exercise_conversion(1);
}

fn exercise_conversion(from: u32) {
    let (expected, audit_count) = (b"v", 1usize);
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let mut bytes = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    for at in [8, 12, 16, 20] {
        bytes[at..at + 4].copy_from_slice(&from.to_le_bytes());
    }
    let mut c = Candidate::default();
    c.put
        .push((ns, manifest.key.clone(), SecureVec::from(bytes)));
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    for key in 0..5u8 {
        c.put
            .push((DATA_NS, vec![key], SecureVec::from(b"v".to_vec())));
    }
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);

    if from == 0 {
        // The production step starts at format 1. Format 0 is refused before any write.
        assert!(rt
            .block_on(crate::root::boot::admit_format(backend, false))
            .is_err());
        assert_eq!(
            old.read(ns, b"step").unwrap().map(|cursor| cursor.to_vec()),
            None
        );
        return;
    }
    let startup = rt
        .block_on(crate::root::boot::admit_format(backend, false))
        .expect("converted, published and admitted");
    let now = Store::new(
        startup
            .store()
            .expect("ordinary admission after the publication"),
        rt.handle().clone(),
    );
    let rows = now.scan(DATA_NS, None, 16).unwrap().rows;
    let mut keys: Vec<_> = rows.iter().map(|(key, _)| key.clone()).collect();
    keys.sort_unstable();
    assert_eq!(keys, (0..5u8).map(|key| vec![key]).collect::<Vec<_>>());
    assert!(rows.iter().all(|(_, value)| value.to_vec() == expected));
    let published = now.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    assert_eq!(
        published[8..12],
        busbar_migrate::records::RECORD_FORMAT.to_le_bytes()
    );
    assert_eq!(published[72..76], [0; 4]);
    assert_eq!(now.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let evolved = now
        .scan(AUDIT_NS, None, 16)
        .unwrap()
        .rows
        .into_iter()
        .filter(|(key, _)| key.starts_with(b"RECORDS_EVOLVED/"))
        .count();
    assert_eq!(evolved, audit_count);

    // The process admitted before the conversion is fenced; its row never lands.
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Fenced);
    assert_eq!(now.read(DATA_NS, &[9]).unwrap().map(|v| v.to_vec()), None);
}

/// A store that declares a small commit bound (its describe `max_out`), over the real backend.
struct DeclaresBound {
    actual: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    bound: usize,
}
impl busbar_contract::persistence::PersistenceBackend for DeclaresBound {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        self.actual.read(request)
    }
    fn scan(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        Some(self.bound)
    }
}

/// M16 (designer 1 CHANGE): a store's declared commit bound sizes COMMIT GROUPS only; every read
/// keeps core's read budget. A 40 KiB record readable before admission stays readable after
/// admission over a store declaring a 128 KiB bound (which the M16 clamp of the global limits
/// turned into a 32 KiB read budget).
#[test]
fn a_record_readable_before_is_readable_after_admission_under_a_declared_commit_bound() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let mut bytes = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    for at in [8, 12, 16, 20] {
        bytes[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
    }
    let big = vec![7u8; 40 * 1024];
    let mut c = Candidate::default();
    c.put
        .push((ns, manifest.key.clone(), SecureVec::from(bytes)));
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    c.put.push((DATA_NS, vec![1], SecureVec::from(big.clone())));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
    assert_eq!(
        old.read(DATA_NS, &[1]).unwrap().map(|v| v.to_vec()),
        Some(big.clone()),
        "readable before"
    );

    let bounded: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        std::sync::Arc::new(DeclaresBound {
            actual: backend,
            bound: 128 * 1024,
        });
    let startup = rt
        .block_on(crate::root::boot::admit_format(bounded, false))
        .expect("a small declared commit bound does not fail admission");
    let now = Store::new(
        startup
            .store()
            .expect("ordinary admission after the publication"),
        rt.handle().clone(),
    );
    assert_eq!(
        now.read(DATA_NS, &[1]).unwrap().map(|v| v.to_vec()),
        Some(big),
        "readable after"
    );
    let rows = now.scan(DATA_NS, None, 16).unwrap().rows;
    assert_eq!(rows.len(), 1, "scanned after");
}

/// FORMATS (VERSIONS-ARE-155-PLUS-ONE: 1.6.0 is 1.5.5 plus one, so its one native record format
/// is 1, with no step; 1.5.5 data enters by import). Every pre-release (1.6.0 development) build
/// kept its manifest in the namespace `busbar.format1`, at the format it wrote (1 before the dev
/// chain's 1 -> 2 step, 2 after it). A dev store at format 1 read by this build as its own format
/// 1 would be misread silently, so the manifest moved to a namespace no build wrote before, and a
/// store whose manifest is still in the retired one is refused at boot, whatever its format,
/// saying a pre-release build wrote it, before any write: the dev manifest stays as it was, no
/// manifest is written beside it, its rows are untouched and the old process is not fenced.
#[test]
fn a_store_a_pre_release_build_wrote_is_refused_at_boot() {
    const RETIRED_MANIFEST_NS: NamespaceId = NamespaceId(*b"busbar.format1\0\0");
    for written in [2u32, 1] {
        let rt = runtime();
        let backend = rt.block_on(crate::root::real_store::native_backend());
        let old = Store::new(
            rt.block_on(crate::root::real_store::core_over(backend.clone())),
            rt.handle().clone(),
        );
        let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
        let ns = NamespaceId(manifest.namespace);
        let mut dev_manifest = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
        for at in [8, 12, 16, 20] {
            dev_manifest[at..at + 4].copy_from_slice(&written.to_le_bytes());
        }
        // The store as a dev build left it: its manifest only in the retired namespace, its first
        // start published, a business row beside it.
        let mut moved = Candidate::default();
        moved.delete.push((ns, manifest.key.clone()));
        moved
            .delete
            .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
        assert_eq!(old.commit(moved).unwrap(), Committed::Applied);
        let mut dev = Candidate::default();
        dev.put.push((
            RETIRED_MANIFEST_NS,
            b"active".to_vec(),
            SecureVec::from(dev_manifest.clone()),
        ));
        dev.put
            .push((DATA_NS, vec![1], SecureVec::from(b"v".to_vec())));
        assert_eq!(old.commit(dev).unwrap(), Committed::Applied);

        let refused = match rt.block_on(crate::root::boot::admit_format(backend, false)) {
            Ok(_) => panic!("a store a pre-release build wrote at format {written} was admitted"),
            Err(refused) => refused,
        };
        for part in ["pre-release", "nothing was written"] {
            assert!(
                refused.contains(part),
                "format {written}: {part:?} missing from {refused}"
            );
        }
        assert_eq!(
            old.read(RETIRED_MANIFEST_NS, b"active")
                .unwrap()
                .map(|m| m.to_vec()),
            Some(dev_manifest),
            "format {written}: the dev manifest is as the dev build wrote it"
        );
        assert_eq!(
            old.read(ns, &manifest.key).unwrap().map(|m| m.to_vec()),
            None,
            "format {written}: no manifest was written beside it"
        );
        assert_eq!(
            old.read(RETIRED_MANIFEST_NS, b"step")
                .unwrap()
                .map(|c| c.to_vec()),
            None
        );
        assert_eq!(
            old.read(DATA_NS, &[1]).unwrap().map(|v| v.to_vec()),
            Some(b"v".to_vec())
        );
        let mut late = Candidate::default();
        late.put
            .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
        assert_eq!(old.commit(late).unwrap(), Committed::Applied);
    }
}

/// The record format the one record-format step converts (VERSIONS-ARE-155-PLUS-ONE: 1 -> 2, the
/// switch's 2 -> 3 step folded into it): the format every SW-BRICK and LEASE fixture is written at.
const OLDER: u32 = busbar_migrate::records::RECORD_FORMAT - 1;

/// `persistence/fleet_caps.rs` `NS`: one of the pre-release custody families the boot refuses
/// (BUSBAR-9029, `custody_leftover`). Not partitioned, so a root test can plant a record in it.
const FLEET_CAPS_NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");

/// A fleet cap record a pre-release (1.6.0-dev) build wrote: version 2, a count no unit name is
/// attached to. Leftover custody: the build that wrote it must settle it.
const PRE_RELEASE_FLEET_RECORD: &[u8] =
    br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#;

/// A current (version 3) fleet cap record: settled history, never custody.
const CURRENT_FLEET_RECORD: &[u8] =
    br#"{"version":3,"requests":0,"spend":0,"units":[{"unit":"widgets","granted":1}]}"#;

/// A store this build initialized, its manifest put back to the record format the one step
/// converts ([`OLDER`], the format the older build reads and writes) with `fleet` planted beside
/// it. Returns the old process's store, the manifest's namespace and key, and the older-format
/// manifest bytes as written.
fn older_format_store(
    rt: &tokio::runtime::Runtime,
    backend: &std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    fleet: &[u8],
) -> (Store, NamespaceId, Vec<u8>, Vec<u8>) {
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let mut bytes = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    for at in [8, 12, 16, 20] {
        bytes[at..at + 4].copy_from_slice(&OLDER.to_le_bytes());
    }
    assert_eq!(bytes[72..76], [0; 4], "no step under way");
    let mut c = Candidate::default();
    c.put
        .push((ns, manifest.key.clone(), SecureVec::from(bytes.clone())));
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    c.put.push((
        FLEET_CAPS_NS,
        b"group:brick@total".to_vec(),
        SecureVec::from(fleet.to_vec()),
    ));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
    (old, ns, manifest.key, bytes)
}

/// SW-BRICK (designer 1A-switch 15:39 BLOCKER 1, pre-check 15:57 OPEN 1): an older-format store
/// that still holds pre-release custody is refused BUSBAR-9029 BEFORE the 1 -> 2 step, and nothing
/// is written: no commit is even attempted through the store (the whole store, not only the
/// manifest), the manifest still reads its older format with no step under way, no step cursor
/// exists, and the old process's epoch is not fenced. The build that wrote the store can still
/// open it and settle (BUSBAR-9029's own remedy); a store stamped current first would be refused
/// by both builds.
#[test]
fn an_older_format_store_with_leftover_custody_is_refused_and_still_reads_its_format() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) =
        older_format_store(&rt, &backend, PRE_RELEASE_FLEET_RECORD);

    let refused = refused_and_untouched(
        &rt,
        std::sync::Arc::new(Watched::over(backend)),
        &old,
        ns,
        &key,
        older_manifest,
    );
    for part in ["BUSBAR-9029", "busbar.fleetcap1"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
}

/// SW-BRICK: the scan before the step refuses custody only. An older-format store with no
/// pre-release custody (a current fleet cap record is settled history) still advances to the
/// current format and admits.
#[test]
fn a_clean_older_format_store_still_advances_to_the_current_format() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, _) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);

    let startup = rt
        .block_on(crate::root::boot::admit_format(backend, false))
        .expect("a clean older-format store is converted and admitted");
    let now = Store::new(
        startup
            .store()
            .expect("ordinary admission after the publication"),
        rt.handle().clone(),
    );
    let published = now.read(ns, &key).unwrap().unwrap().to_vec();
    assert_eq!(published[8..12], (OLDER + 1).to_le_bytes());
    assert_eq!(
        published[8..12],
        busbar_migrate::records::RECORD_FORMAT.to_le_bytes()
    );
    assert_eq!(published[72..76], [0; 4]);
    assert_eq!(now.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    assert_eq!(
        now.read(FLEET_CAPS_NS, b"group:brick@total")
            .unwrap()
            .map(|v| v.to_vec()),
        Some(CURRENT_FLEET_RECORD.to_vec())
    );
    // The opening fenced the old epoch.
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Fenced);
}

/// The store as the boot hands it to admission, watched: every commit attempted through it is
/// counted (a refusal that writes nothing attempts none), the first read can answer under a
/// foreign clock authority, and every scan of one namespace can fail.
struct Watched {
    actual: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    commits: std::sync::atomic::AtomicUsize,
    foreign_first_read: std::sync::atomic::AtomicBool,
    failing_scans: Option<NamespaceId>,
    /// A write of a node of the older build, run once before the first commit attempted through
    /// the watched store (the opening): between the check and the opening.
    before_first_commit: Hook,
    /// A write of a node of the older build, run once before the first scan of this namespace (the
    /// custody scan): between the first lease read and the end of the scan.
    during_scan: Option<(NamespaceId, Hook)>,
}

/// A write a node of the older build makes while the boot is under way, run at most once.
type Hook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// Run `hook` once, if armed, on its own thread: the old process's store makes blocking calls,
/// which a thread of the boot's runtime cannot.
fn run_once(hook: &Hook) {
    let taken = hook.lock().unwrap().take();
    if let Some(write) = taken {
        std::thread::scope(|scope| {
            scope
                .spawn(write)
                .join()
                .expect("the older node's write ran");
        });
    }
}

impl Watched {
    fn over(actual: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>) -> Self {
        Self {
            actual,
            commits: std::sync::atomic::AtomicUsize::new(0),
            foreign_first_read: std::sync::atomic::AtomicBool::new(false),
            failing_scans: None,
            before_first_commit: std::sync::Mutex::new(None),
            during_scan: None,
        }
    }
    fn commits(&self) -> usize {
        self.commits.load(std::sync::atomic::Ordering::SeqCst)
    }
}
impl busbar_contract::persistence::PersistenceBackend for Watched {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.actual.info()
    }
    fn read(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            let answer = self.actual.read(request).await?;
            if !self
                .foreign_first_read
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(answer);
            }
            Ok(match answer {
                busbar_contract::persistence::ReadResult::Values {
                    observed_at,
                    values,
                } => busbar_contract::persistence::ReadResult::Values {
                    observed_at: busbar_contract::persistence::ClockObservation {
                        authority: [0xEE; 16],
                        unix_seconds: observed_at.unix_seconds,
                    },
                    values,
                },
                other => other,
            })
        })
    }
    fn scan(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        if let Some((namespace, hook)) = &self.during_scan {
            if *namespace == request.namespace {
                run_once(hook);
            }
        }
        if self.failing_scans == Some(request.namespace) {
            return Box::pin(async { Err(busbar_contract::persistence::Failure::Unavailable) });
        }
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        run_once(&self.before_first_commit);
        self.commits
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.actual.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.actual.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.actual.max_commit_bytes()
    }
}

/// `rows` committed raw by the old (older-format) process, beside what it already holds.
fn plant(old: &Store, rows: Vec<(NamespaceId, Vec<u8>, Vec<u8>)>) {
    let mut c = Candidate::default();
    for (ns, key, value) in rows {
        c.put.push((ns, key, SecureVec::from(value)));
    }
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
}

/// A lease row of the boot identity's node registry (`persistence/boot_identity.rs`: instance
/// `busbar.boot`, schema `busbar.node.v1`, `LeaseRow` = holder (16) ‖ expires_ms (8, BE)) at its
/// raw address, as a node of the older build writes it.
fn lease_row(key: &[u8], expires_ms: u64) -> (NamespaceId, Vec<u8>, Vec<u8>) {
    let address = busbar_kernel::persistence::scoped::migration_address(
        true,
        busbar_kernel::persistence::boot_identity::INSTANCE,
        busbar_kernel::persistence::boot_identity::NODE_SCHEMA,
        key,
    )
    .expect("a node registry address");
    let mut value = vec![7u8; 16];
    value.extend_from_slice(&expires_ms.to_be_bytes());
    (NamespaceId(address.namespace), address.key, value)
}

/// The writer lease key of an older node (`writer:` ‖ epoch (8, BE) ‖ writer (16)).
fn writer_lease_key(epoch: u64, writer: u8) -> Vec<u8> {
    [b"writer:".as_slice(), &epoch.to_be_bytes(), &[writer; 16]].concat()
}

/// The store's clock in ms, as every lease is stamped and judged.
fn store_now_ms(
    rt: &tokio::runtime::Runtime,
    backend: &std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> u64 {
    rt.block_on(backend.clock(backend.info().dataset))
        .expect("the store's clock")
        .unix_seconds
        * 1_000
}

/// THE SWITCH, freeze bar 1 (designer 1A-switch, SW-BRICK CHANGE): a node of the build that wrote
/// the store, still RUNNING (its lease live in the boot identity's node registry), could commit
/// custody after the custody scan and before the opening, which then fences it and strands its
/// custody at the current format. The one-way step is refused while another node's lease is live,
/// coded, saying to stop every node of the older build first, and NOTHING is written: no commit is
/// even attempted, the manifest still reads its older format, no step cursor exists, the old epoch
/// still commits.
#[test]
fn a_live_older_node_refuses_the_format_step_and_the_store_still_reads_its_format() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let live_until = store_now_ms(&rt, &backend) + 60_000;
    plant(
        &old,
        vec![lease_row(&writer_lease_key(1, 0x42), live_until)],
    );
    let watched = std::sync::Arc::new(Watched::over(backend));
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();

    let refused = match rt.block_on(crate::root::boot::admit_format(admitting, false)) {
        Ok(_) => panic!("the format step ran while a node of the older build was live"),
        Err(refused) => refused,
    };
    for part in [
        "stop every node of the older build first",
        "nothing was written",
    ] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(watched.commits(), 0, "the refusal attempted no commit");
    assert_eq!(
        old.read(ns, &key).unwrap().map(|m| m.to_vec()),
        Some(older_manifest),
        "the manifest still reads its older format, no step under way"
    );
    assert_eq!(old.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Applied);
}

/// The same rule refuses only a LIVE lease: a node of the older build that stopped (its host lease
/// released to 0, its writer lease lapsed) does not hold the step back.
#[test]
fn a_stopped_older_node_does_not_hold_the_format_step_back() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, _) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let lapsed = store_now_ms(&rt, &backend).saturating_sub(60_000);
    plant(
        &old,
        vec![
            lease_row(&writer_lease_key(1, 0x42), lapsed),
            lease_row(b"lease:older-host", 0),
        ],
    );

    let startup = rt
        .block_on(crate::root::boot::admit_format(backend, false))
        .expect("a store whose older nodes all stopped is converted and admitted");
    let now = Store::new(
        startup
            .store()
            .expect("ordinary admission after the publication"),
        rt.handle().clone(),
    );
    let published = now.read(ns, &key).unwrap().unwrap().to_vec();
    assert_eq!(published[8..12], (OLDER + 1).to_le_bytes());
}

/// LEASE (freeze bars 1 + 3, BAR13 NEEDS): `admit_format` over `watched` (an older-format store
/// whose node registry an older node writes while the boot is under way) refuses the step, coded,
/// with its way out, and the store is as the older build left it: its manifest, no step cursor, the
/// old epoch not fenced, and the older node's write in place. Returns the refusal.
fn refused_by_a_moving_registry(
    rt: &tokio::runtime::Runtime,
    watched: Watched,
    old: &Store,
    ns: NamespaceId,
    key: &[u8],
    older_manifest: Vec<u8>,
    written: &(NamespaceId, Vec<u8>, Vec<u8>),
) -> String {
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        std::sync::Arc::new(watched);
    let refused = match rt.block_on(crate::root::boot::admit_format(admitting, false)) {
        Ok(_) => panic!(
            "the format step opened although a node of the older build wrote its lease row \
             after the check"
        ),
        Err(refused) => refused,
    };
    for part in [
        "stop every node of the older build first",
        "nothing was written",
    ] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(
        old.read(ns, key).unwrap().map(|m| m.to_vec()),
        Some(older_manifest),
        "the manifest still reads its older format, no step under way"
    );
    assert_eq!(old.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let (lease_ns, lease_key, lease) = written;
    assert_eq!(
        old.read(*lease_ns, lease_key).unwrap().map(|v| v.to_vec()),
        Some(lease.clone()),
        "the older node's lease row is as it wrote it"
    );
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(
        old.commit(late).unwrap(),
        Committed::Applied,
        "the old epoch was not fenced"
    );
    refused
}

/// LEASE (freeze bars 1 + 3; BAR13 NEEDS: "the lease rows observed belong in the opening's own
/// predicates"). The registry read before the step finds the older node's writer lease lapsed;
/// the node then RENEWS it after that read and before the opening (it was only slow, not
/// stopped). The opening carries every lease row the check observed as an exact predicate, so it
/// fails and the step is refused, nothing written. Before LEASE the opening carried none of them:
/// it applied, fenced the renewing node and the format step ran.
#[test]
fn an_older_node_renewing_its_lease_between_the_check_and_the_opening_refuses_the_step() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let now = store_now_ms(&rt, &backend);
    let lease = writer_lease_key(1, 0x42);
    plant(&old, vec![lease_row(&lease, now.saturating_sub(60_000))]);
    let renewed = lease_row(&lease, now + 60_000);
    let old = std::sync::Arc::new(old);
    let watched = Watched::over(backend);
    {
        let (old, renewed) = (std::sync::Arc::clone(&old), renewed.clone());
        let write: Box<dyn FnOnce() + Send> = Box::new(move || plant(&old, vec![renewed]));
        *watched.before_first_commit.lock().unwrap() = Some(write);
    }
    refused_by_a_moving_registry(&rt, watched, &old, ns, &key, older_manifest, &renewed);
}

/// LEASE: the same for a node of the older build that STARTS between the check and the opening
/// on a host that ran one before: its host lease (released to 0 at that node's clean stop, so not
/// live at the check) is taken again. The opening's exact predicate on that row fails it.
#[test]
fn an_older_node_starting_on_a_known_host_between_the_check_and_the_opening_refuses_the_step() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let now = store_now_ms(&rt, &backend);
    plant(&old, vec![lease_row(b"lease:older-host", 0)]);
    let taken = lease_row(b"lease:older-host", now + 60_000);
    let old = std::sync::Arc::new(old);
    let watched = Watched::over(backend);
    {
        let (old, taken) = (std::sync::Arc::clone(&old), taken.clone());
        let write: Box<dyn FnOnce() + Send> = Box::new(move || plant(&old, vec![taken]));
        *watched.before_first_commit.lock().unwrap() = Some(write);
    }
    refused_by_a_moving_registry(&rt, watched, &old, ns, &key, older_manifest, &taken);
}

/// LEASE: the custody scan runs between the registry read and the opening, and on a large store it
/// is long. A node of the older build that starts on a host never seen before writes only NEW
/// registry rows, which no exact predicate on the rows observed before can name. So the registry
/// is read again after the scan, and the step is refused unless it reads exactly as before the
/// scan (no row written, none new): a node that started, or one that started and stopped, during
/// the scan could have committed custody the scan did not see. Before LEASE the step ran.
#[test]
fn an_older_node_starting_on_a_new_host_during_the_custody_scan_refuses_the_step() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let now = store_now_ms(&rt, &backend);
    // Its writer lease already lapsed by the time the registry is read again (it started, wrote
    // and stopped while the scan ran): not live, still a row the first read did not hold.
    let started = lease_row(&writer_lease_key(1, 0x43), now.saturating_sub(1));
    let old = std::sync::Arc::new(old);
    let mut watched = Watched::over(backend);
    {
        let (old, started) = (std::sync::Arc::clone(&old), started.clone());
        let write: Box<dyn FnOnce() + Send> = Box::new(move || plant(&old, vec![started]));
        watched.during_scan = Some((FLEET_CAPS_NS, std::sync::Mutex::new(Some(write))));
    }
    refused_by_a_moving_registry(&rt, watched, &old, ns, &key, older_manifest, &started);
}

/// `persistence/partition.rs` `namespace`, mirrored: the derived namespace of a partitioned
/// custody family (kernel-private there). If the two ever differ, the planted record lands where
/// no scan looks and the refusal tests below fail loudly; they never pass silently.
fn partition(owner: &[u8; 16], parts: &[&[u8]]) -> NamespaceId {
    let mut hash = busbar_contract::digest::Sha256Stream::new();
    hash.update(b"busbar.persistence.partition/1\0");
    hash.update(owner);
    hash.update((parts.len() as u64).to_be_bytes());
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let digest = hash.finish();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[0] |= 0x80;
    NamespaceId(bytes)
}

/// `admit_format` over `watched` refuses, attempting no commit, and the older-format store is as it
/// was: its manifest, no step cursor, and the old epoch still commits. Returns the refusal.
fn refused_and_untouched(
    rt: &tokio::runtime::Runtime,
    watched: std::sync::Arc<Watched>,
    old: &Store,
    ns: NamespaceId,
    key: &[u8],
    older_manifest: Vec<u8>,
) -> String {
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();
    let refused = match rt.block_on(crate::root::boot::admit_format(admitting, false)) {
        Ok(_) => panic!("the format step ran on a store it must refuse"),
        Err(refused) => refused,
    };
    assert!(
        refused.contains("nothing was written"),
        "the refusal says nothing was written: {refused}"
    );
    assert_eq!(
        watched.commits(),
        0,
        "nothing was written: no commit was even attempted ({refused})"
    );
    assert_eq!(
        old.read(ns, key).unwrap().map(|m| m.to_vec()),
        Some(older_manifest),
        "the manifest still reads its older format, no step under way"
    );
    assert_eq!(old.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Applied);
    refused
}

/// SW-BRICK CHANGE (designer 1A-switch): one admit_format fixture per custody kind. A unit
/// checkpoint (`busbar.unitcp.v1`, in its registered node's partition: ANY row is pending).
#[test]
fn an_older_format_store_with_a_unit_checkpoint_is_refused_and_nothing_is_written() {
    const UNIT_CHECKPOINTS: &[u8; 16] = b"busbar.unitcp.v1";
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let node = 0x0123_4567_89ab_cdefu64;
    // The node as a 1.5.5-shaped registration (`host:` -> its 8-byte id), then its checkpoint.
    let registered = busbar_kernel::persistence::scoped::migration_address(
        true,
        busbar_kernel::persistence::boot_identity::INSTANCE,
        busbar_kernel::persistence::boot_identity::NODE_SCHEMA,
        b"host:older-host",
    )
    .unwrap();
    plant(
        &old,
        vec![
            (
                NamespaceId(registered.namespace),
                registered.key,
                node.to_be_bytes().to_vec(),
            ),
            (
                partition(UNIT_CHECKPOINTS, &[&node.to_be_bytes()]),
                [&UNIT_CHECKPOINTS[..], &node.to_be_bytes(), b"unit-1"].concat(),
                b"a running unit's checkpoint".to_vec(),
            ),
        ],
    );
    let refused = refused_and_untouched(
        &rt,
        std::sync::Arc::new(Watched::over(backend)),
        &old,
        ns,
        &key,
        older_manifest,
    );
    for part in ["BUSBAR-9029", "busbar.unitcp.v1"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
}

/// SW-BRICK CHANGE: a recovery head WITHOUT a ledger receipt (`busbar.recover1`, partitioned by
/// the operation's first byte): an undecided operation, pending custody.
#[test]
fn an_older_format_store_with_a_recovery_head_without_a_receipt_is_refused_and_nothing_is_written()
{
    const RECOVERY_HEADS: &[u8; 16] = b"busbar.recover1\0";
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let operation = [0x5Au8; 16];
    plant(
        &old,
        vec![(
            partition(RECOVERY_HEADS, &[&[operation[0]]]),
            [&RECOVERY_HEADS[..], &operation[..]].concat(),
            b"an undecided operation's head".to_vec(),
        )],
    );
    let refused = refused_and_untouched(
        &rt,
        std::sync::Arc::new(Watched::over(backend)),
        &old,
        ns,
        &key,
        older_manifest,
    );
    for part in ["BUSBAR-9029", "busbar.recover1"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
}

/// SW-BRICK CHANGE: a custody scan that cannot complete refuses ("cannot be proven free"), never
/// reads as "none found", and writes nothing.
#[test]
fn an_older_format_store_whose_custody_scan_fails_is_refused_and_nothing_is_written() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let mut watched = Watched::over(backend);
    watched.failing_scans = Some(FLEET_CAPS_NS);
    let refused = refused_and_untouched(
        &rt,
        std::sync::Arc::new(watched),
        &old,
        ns,
        &key,
        older_manifest,
    );
    assert!(
        refused.contains("custody scan could not complete"),
        "a failed scan is a refusal, never a pass: {refused}"
    );
}

/// SW-BRICK CHANGE: the format record read before the step checks the clock authority, as every
/// other raw read does: an answer under a foreign clock authority is not this store's answer, so
/// the step is refused before anything is written, never classified from it.
#[test]
fn a_format_record_read_under_a_foreign_clock_authority_refuses_the_step() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, older_manifest) = older_format_store(&rt, &backend, CURRENT_FLEET_RECORD);
    let watched = Watched::over(backend);
    watched
        .foreign_first_read
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = refused_and_untouched(
        &rt,
        std::sync::Arc::new(watched),
        &old,
        ns,
        &key,
        older_manifest,
    );
    assert!(
        refused.contains("clock authority"),
        "the refusal names the foreign clock authority: {refused}"
    );
}

/// Where every pre-release (1.6.0 development) build kept its manifest (`busbar.format1`), named
/// by its bytes: the store a dev build wrote is planted there whatever this build calls its own
/// manifest namespace.
const DEV_MANIFEST_NS: NamespaceId = NamespaceId(*b"busbar.format1\0\0");

/// The record format the dev builds wrote last (after the dev chain's 1 -> 2 step): the number the
/// switch's own `RECORD_FORMAT` also reads, so only where the manifest lives tells them apart.
const DEV_FORMAT: u32 = 2;

/// A store exactly as a pre-release (1.6.0 development) build at format 2 left it, with `rows`
/// beside it: its manifest (this store's own, at [`DEV_FORMAT`], no step under way) only in
/// [`DEV_MANIFEST_NS`], its first start published, and a business row. Returns the dev process's
/// store and every row planted (address and bytes), for the caller to prove each one untouched.
fn dev_format_two_store(
    rt: &tokio::runtime::Runtime,
    backend: &std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    rows: Vec<(NamespaceId, Vec<u8>, Vec<u8>)>,
) -> (Store, Vec<(NamespaceId, Vec<u8>, Vec<u8>)>) {
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let mut dev_manifest = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    for at in [8, 12, 16, 20] {
        dev_manifest[at..at + 4].copy_from_slice(&DEV_FORMAT.to_le_bytes());
    }
    assert_eq!(dev_manifest[72..76], [0; 4], "no step under way");
    // Its first start published away (absent), as every older-format fixture above.
    let mut moved = Candidate::default();
    moved.delete.push((ns, manifest.key.clone()));
    moved
        .delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    assert_eq!(old.commit(moved).unwrap(), Committed::Applied);
    let mut planted = vec![
        (DEV_MANIFEST_NS, b"active".to_vec(), dev_manifest),
        (DATA_NS, vec![1], b"v".to_vec()),
    ];
    planted.extend(rows);
    plant(&old, planted.clone());
    (old, planted)
}

/// B6 (designer full read 23:00, BLOCKER 6, bar 1): the production boot admission
/// (`admit_format`, as S6 calls it: initializing an empty store allowed) over a store a dev build
/// wrote at record format 2 refuses it, naming a pre-release build, and NOTHING is written: no
/// commit is even attempted through the store, every row the dev build left reads as it wrote it,
/// no manifest or step cursor appears where this build keeps its own, and the dev process's epoch
/// is not fenced.
fn dev_store_refused_and_untouched(
    rt: &tokio::runtime::Runtime,
    backend: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    old: &Store,
    planted: &[(NamespaceId, Vec<u8>, Vec<u8>)],
) {
    let watched = std::sync::Arc::new(Watched::over(backend));
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();
    let refused = match rt.block_on(crate::root::boot::admit_format(admitting, true)) {
        Ok(_) => panic!("a store a pre-release build wrote at format 2 was admitted as current"),
        Err(refused) => refused,
    };
    for part in ["PRE-RELEASE", "pre-release", "nothing was written"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(
        watched.commits(),
        0,
        "nothing was written: no commit was even attempted ({refused})"
    );
    for (ns, key, bytes) in planted {
        assert_eq!(
            old.read(*ns, key).unwrap().map(|v| v.to_vec()),
            Some(bytes.clone()),
            "the dev build's row {ns:?}/{key:?} is as it wrote it"
        );
    }
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    assert_ne!(
        ns, DEV_MANIFEST_NS,
        "this build keeps its manifest elsewhere"
    );
    assert_eq!(
        old.read(ns, &manifest.key).unwrap().map(|m| m.to_vec()),
        None,
        "no manifest was written beside the dev one"
    );
    assert_eq!(old.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    assert_eq!(
        old.read(DEV_MANIFEST_NS, b"step")
            .unwrap()
            .map(|c| c.to_vec()),
        None
    );
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(
        old.commit(late).unwrap(),
        Committed::Applied,
        "the dev process's epoch is not fenced"
    );
}

/// B6 (a): a format-2 dev store holding pre-release custody (a unit checkpoint of a registered
/// node and a pre-release fleet cap record): before, it read as Current, so the pre-step scan
/// never ran and the boot admitted it. Refused at admission, nothing written; the dev build that
/// wrote it can still open it and settle.
#[test]
fn a_format_two_dev_store_with_custody_is_refused_at_boot_and_nothing_is_written() {
    const UNIT_CHECKPOINTS: &[u8; 16] = b"busbar.unitcp.v1";
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let node = 0x0123_4567_89ab_cdefu64;
    let registered = busbar_kernel::persistence::scoped::migration_address(
        true,
        busbar_kernel::persistence::boot_identity::INSTANCE,
        busbar_kernel::persistence::boot_identity::NODE_SCHEMA,
        b"host:dev-host",
    )
    .unwrap();
    let (old, planted) = dev_format_two_store(
        &rt,
        &backend,
        vec![
            (
                NamespaceId(registered.namespace),
                registered.key,
                node.to_be_bytes().to_vec(),
            ),
            (
                partition(UNIT_CHECKPOINTS, &[&node.to_be_bytes()]),
                [&UNIT_CHECKPOINTS[..], &node.to_be_bytes(), b"unit-1"].concat(),
                b"a running unit's checkpoint".to_vec(),
            ),
            (
                FLEET_CAPS_NS,
                b"group:brick@total".to_vec(),
                PRE_RELEASE_FLEET_RECORD.to_vec(),
            ),
        ],
    );
    dev_store_refused_and_untouched(&rt, backend, &old, &planted);
}

/// B6 (b): a format-2 dev store whose dev node is still RUNNING (its writer lease live in the node
/// registry): before, it read as Current and the live-lease check never ran, so a switched node
/// and a dev node shared the rows, neither seeing the other's spend. Refused at admission, nothing
/// written, the live dev node's lease untouched.
#[test]
fn a_format_two_dev_store_with_a_live_dev_lease_is_refused_at_boot_and_nothing_is_written() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let live_until = store_now_ms(&rt, &backend) + 60_000;
    let (old, planted) = dev_format_two_store(
        &rt,
        &backend,
        vec![lease_row(&writer_lease_key(1, 0x42), live_until)],
    );
    dev_store_refused_and_untouched(&rt, backend, &old, &planted);
}

/// B6 follow-up (money doctor; FX-FLEET deleted hydrate's copy, so the book's scan is the boot's
/// only BUSBAR-9029 scan): a store at THIS build's format, its manifest in this build's own
/// namespace (so admission admits it: not PRE-RELEASE), that still carries pre-release custody (a
/// recovery head without a ledger receipt) is refused by the boot book with BUSBAR-9029 BEFORE the
/// book writes anything: no commit is attempted through the store from the book's start to its
/// refusal (no node taken, no deployment id kept, no generation advanced, no journal), and the
/// custody row reads as it was written. Red at bf4ed858a4, where the scan ran after take_node,
/// keep_deployment_id and advance_generation.
#[test]
fn a_current_store_with_pre_release_custody_is_refused_by_the_boot_book_before_any_write() {
    const RECOVERY_HEADS: &[u8; 16] = b"busbar.recover1\0";
    crate::dist_root_install::install();
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let current = old
        .read(NamespaceId(manifest.namespace), &manifest.key)
        .unwrap()
        .expect("this build's manifest, in its own namespace")
        .to_vec();
    assert_eq!(
        current[8..12],
        busbar_migrate::records::RECORD_FORMAT.to_le_bytes(),
        "a current-format store"
    );
    let operation = [0x5Au8; 16];
    let head = (
        partition(RECOVERY_HEADS, &[&[operation[0]]]),
        [&RECOVERY_HEADS[..], &operation[..]].concat(),
        b"an undecided operation's head".to_vec(),
    );
    plant(&old, vec![head.clone()]);

    let watched = std::sync::Arc::new(Watched::over(backend));
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();
    let (before, refused, admitted) = rt.block_on(async {
        let startup = crate::root::boot::admit_format(admitting, true)
            .await
            .expect("a current-format store in this build's namespace is admitted");
        let core = startup.store().expect("ordinary admission");
        let admitted = core.clone();
        crate::root::test_plugins::bind_operator();
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            serde_json::json!({
                "providers": {},
                "store": { "module": crate::root::test_plugins::linked_store_module() },
                "auth": crate::root::test_plugins::operator_auth(),
                "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            }),
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the deployment parses");
        let config = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the deployment resolves");
        let rules = std::sync::Arc::new(crate::root::door_steps::Rules::default())
            as std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>;
        // The candidate is built with the actual bootstrap owners, as boot builds it: they supply
        // the secret plan the operator auth's sources need.
        let rules = crate::root::real_store::owned_rules(&config, &Default::default(), rules).await;
        let (app, _rotate, limits) = busbar_kernel::appbuild::build_app_from_config_with_store(
            crate::root::test_plugins::plaintext_listeners(config),
            Default::default(),
            None,
            Default::default(),
            Default::default(),
            (None, None),
            None,
            &rules,
            Some(core),
            false,
        )
        .await
        .expect("the application builds over the admitted store");
        limits.stage_boot();
        let before = watched.commits();
        let refused = match crate::root::boot::book(&app, "test-store").await {
            Ok(_) => panic!("the boot book opened over a store holding pre-release custody"),
            Err(failure) => failure.reason().to_owned(),
        };
        (before, refused, admitted)
    });
    // Read through the admitted store: admission may have fenced the planting process.
    let now = Store::new(admitted, rt.handle().clone());
    for part in ["BUSBAR-9029", "busbar.recover1"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(
        watched.commits(),
        before,
        "the book refused before writing anything: no commit attempted ({refused})"
    );
    assert_eq!(
        now.read(head.0, &head.1).unwrap().map(|v| v.to_vec()),
        Some(head.2),
        "the custody row reads as it was written"
    );
}
