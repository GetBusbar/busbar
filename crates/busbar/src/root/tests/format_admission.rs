// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #319 r4 §5 and §13 ("production root S6 reachability"), through the gateway's own admission
//! path. 1.6.0 has one native record format, 1, and no step (VERSIONS-ARE-155-PLUS-ONE: 1.5.5
//! data enters by import): any other format is refused before any write, and so is a store a
//! pre-release (1.6.0 development) build wrote, its manifest still in the retired namespace.

use busbar_contract::persistence::{witness, NamespaceId};
use busbar_contract::secure::SecureVec;
use busbar_migrate::records::{Candidate, Committed, RecordStore};

use super::Store;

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

/// No release wrote record format 0 and 1.6.0 has no step from it: a manifest at format 0 is
/// refused before any write (no step cursor is written).
#[test]
fn format_zero_is_refused_before_any_write() {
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
        bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
    }
    let mut c = Candidate::default();
    c.put
        .push((ns, manifest.key.clone(), SecureVec::from(bytes.clone())));
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    for key in 0..5u8 {
        c.put
            .push((DATA_NS, vec![key], SecureVec::from(b"v".to_vec())));
    }
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);

    assert!(rt
        .block_on(crate::root::boot::admit_format(backend, false))
        .is_err());
    assert_eq!(
        old.read(ns, b"step").unwrap().map(|cursor| cursor.to_vec()),
        None
    );
    assert_eq!(
        old.read(ns, &manifest.key).unwrap().map(|m| m.to_vec()),
        Some(bytes)
    );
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
        bytes[at..at + 4].copy_from_slice(&busbar_migrate::records::RECORD_FORMAT.to_le_bytes());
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
        startup.store().expect("ordinary admission"),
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
///
/// FORMATS2 (designer 1A-switch e1): the store is refused the same way whatever else the dev
/// build left in it, and all of it is left as it was: its birth record (kept, or its first start
/// published), a pre-release custody row (a fleet cap record of a pre-release format, the rows
/// the deleted pre-step custody scan refused) and, at format 1, its 1 -> 2 step under way (the
/// manifest's `migrating_to` tail and a step cursor beside it).
#[test]
fn a_store_a_pre_release_build_wrote_is_refused_at_boot() {
    const RETIRED_MANIFEST_NS: NamespaceId = NamespaceId(*b"busbar.format1\0\0");
    const DEV_FLEET_CAPS_NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");
    const DEV_FLEET_KEY: &[u8] = b"group:brick@total";
    const DEV_FLEET_RECORD: &[u8] = br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#;
    const DEV_STEP_CURSOR: &[u8] = b"dev 1 -> 2 step cursor";
    for written in [2u32, 1] {
        for birth_kept in [false, true] {
            let case = format!("format {written}, birth record kept {birth_kept}");
            let mid_step = written == 1;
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
            if mid_step {
                dev_manifest[72..76].copy_from_slice(&2u32.to_le_bytes());
            }
            // The store as a dev build left it: its manifest only in the retired namespace, its
            // birth record (or its first start published), a pre-release custody row, at format
            // 1 its step under way, and a business row beside it.
            let mut moved = Candidate::default();
            moved.delete.push((ns, manifest.key.clone()));
            if !birth_kept {
                moved
                    .delete
                    .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
            }
            assert_eq!(old.commit(moved).unwrap(), Committed::Applied);
            let birth = old
                .read(witness::BIRTH_NAMESPACE, witness::BIRTH_KEY)
                .unwrap()
                .map(|b| b.to_vec());
            assert_eq!(birth.is_some(), birth_kept, "{case}: the birth record");
            let mut dev = Candidate::default();
            dev.put.push((
                RETIRED_MANIFEST_NS,
                b"active".to_vec(),
                SecureVec::from(dev_manifest.clone()),
            ));
            dev.put.push((
                DEV_FLEET_CAPS_NS,
                DEV_FLEET_KEY.to_vec(),
                SecureVec::from(DEV_FLEET_RECORD.to_vec()),
            ));
            if mid_step {
                dev.put.push((
                    RETIRED_MANIFEST_NS,
                    b"step".to_vec(),
                    SecureVec::from(DEV_STEP_CURSOR.to_vec()),
                ));
            }
            dev.put
                .push((DATA_NS, vec![1], SecureVec::from(b"v".to_vec())));
            assert_eq!(old.commit(dev).unwrap(), Committed::Applied);

            let watched = std::sync::Arc::new(Watched::over(backend));
            let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
                watched.clone();
            let refused = match rt.block_on(crate::root::boot::admit_format(admitting, false)) {
                Ok(_) => panic!("{case}: a store a pre-release build wrote was admitted"),
                Err(refused) => refused,
            };
            for part in [
                crate::root::boot::PRE_RELEASE_STORE_REFUSAL,
                "pre-release",
                "nothing was written",
            ] {
                assert!(
                    refused.contains(part),
                    "{case}: {part:?} missing from {refused}"
                );
            }
            assert_eq!(
                watched.commits(),
                0,
                "{case}: nothing was written: no commit was even attempted ({refused})"
            );
            assert_eq!(
                old.read(RETIRED_MANIFEST_NS, b"active")
                    .unwrap()
                    .map(|m| m.to_vec()),
                Some(dev_manifest),
                "{case}: the dev manifest is as the dev build wrote it"
            );
            assert_eq!(
                old.read(ns, &manifest.key).unwrap().map(|m| m.to_vec()),
                None,
                "{case}: no manifest was written beside it"
            );
            assert_eq!(
                old.read(RETIRED_MANIFEST_NS, b"step")
                    .unwrap()
                    .map(|c| c.to_vec()),
                mid_step.then(|| DEV_STEP_CURSOR.to_vec()),
                "{case}: the step cursor is as the dev build left it"
            );
            assert_eq!(
                old.read(ns, b"step").unwrap().map(|c| c.to_vec()),
                None,
                "{case}: no step cursor was written beside the new manifest's place"
            );
            assert_eq!(
                old.read(witness::BIRTH_NAMESPACE, witness::BIRTH_KEY)
                    .unwrap()
                    .map(|b| b.to_vec()),
                birth,
                "{case}: the birth record is as it was"
            );
            assert_eq!(
                old.read(DEV_FLEET_CAPS_NS, DEV_FLEET_KEY)
                    .unwrap()
                    .map(|v| v.to_vec()),
                Some(DEV_FLEET_RECORD.to_vec()),
                "{case}: the custody row is untouched"
            );
            assert_eq!(
                old.read(DATA_NS, &[1]).unwrap().map(|v| v.to_vec()),
                Some(b"v".to_vec()),
                "{case}: the business row is untouched"
            );
            let mut late = Candidate::default();
            late.put
                .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
            assert_eq!(
                old.commit(late).unwrap(),
                Committed::Applied,
                "{case}: the old process is not fenced"
            );
        }
    }
}

/// A store this build initialized, its first start published away: the store a later boot
/// admits. Returns the old process's store, the manifest's namespace and key, and its bytes.
fn current_store(
    rt: &tokio::runtime::Runtime,
    backend: &std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> (Store, NamespaceId, Vec<u8>, Vec<u8>) {
    let old = Store::new(
        rt.block_on(crate::root::real_store::core_over(backend.clone())),
        rt.handle().clone(),
    );
    let manifest = busbar_kernel::persistence::import_target::target::manifest_address();
    let ns = NamespaceId(manifest.namespace);
    let bytes = old.read(ns, &manifest.key).unwrap().unwrap().to_vec();
    let mut c = Candidate::default();
    c.delete
        .push((witness::BIRTH_NAMESPACE, witness::BIRTH_KEY.to_vec()));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
    (old, ns, manifest.key, bytes)
}

/// The store as the boot hands it to admission, watched: every commit attempted through it is
/// counted (a refusal that writes nothing attempts none), and the first read can answer under a
/// foreign clock authority.
struct Watched {
    actual: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    commits: std::sync::atomic::AtomicUsize,
    foreign_first_read: std::sync::atomic::AtomicBool,
}

impl Watched {
    fn over(actual: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>) -> Self {
        Self {
            actual,
            commits: std::sync::atomic::AtomicUsize::new(0),
            foreign_first_read: std::sync::atomic::AtomicBool::new(false),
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
        self.actual.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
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

/// `admit_format` over `watched` refuses, attempting no commit, and the store is as it was: its
/// manifest, no step cursor, and the old process still commits. Returns the refusal.
fn refused_and_untouched(
    rt: &tokio::runtime::Runtime,
    watched: std::sync::Arc<Watched>,
    old: &Store,
    ns: NamespaceId,
    key: &[u8],
    manifest: Vec<u8>,
) -> String {
    let admitting: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();
    let refused = match rt.block_on(crate::root::boot::admit_format(admitting, false)) {
        Ok(_) => panic!("admission admitted a store it must refuse"),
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
        Some(manifest),
        "the manifest is as it was"
    );
    assert_eq!(old.read(ns, b"step").unwrap().map(|c| c.to_vec()), None);
    let mut late = Candidate::default();
    late.put
        .push((DATA_NS, vec![9], SecureVec::from(b"late".to_vec())));
    assert_eq!(old.commit(late).unwrap(), Committed::Applied);
    refused
}

/// SW-BRICK CHANGE: the format record read before admission checks the clock authority, as every
/// other raw read does: an answer under a foreign clock authority is not this store's answer, so
/// admission is refused before anything is written, never classified from it. The read runs on
/// every boot, whatever the store's format.
#[test]
fn a_format_record_read_under_a_foreign_clock_authority_refuses_the_step() {
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, manifest) = current_store(&rt, &backend);
    let watched = Watched::over(backend);
    watched
        .foreign_first_read
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused =
        refused_and_untouched(&rt, std::sync::Arc::new(watched), &old, ns, &key, manifest);
    assert!(
        refused.contains("clock authority"),
        "the refusal names the foreign clock authority: {refused}"
    );
}

/// Where every pre-release (1.6.0 development) build kept its manifest (`busbar.format1`), named
/// by its bytes: the store a dev build wrote is planted there whatever this build calls its own
/// manifest namespace.
const DEV_MANIFEST_NS: NamespaceId = NamespaceId(*b"busbar.format1\0\0");

/// The record format the dev builds wrote last (after the dev chain's 1 -> 2 step). This build
/// writes format 1 (FORMATS) and reads no other; where the manifest lives refuses the store first.
const DEV_FORMAT: u32 = 2;

/// `persistence/custody_leftover.rs` `FLEET_CAPS_NAME`: the namespace the pre-release builds kept
/// fleet cap records in (this build writes `busbar.fleetcaps`, FORMATS 5), one of the pre-release
/// custody families the boot refuses (BUSBAR-9029). Not partitioned, so a root test can plant a
/// record in it.
const FLEET_CAPS_NS: NamespaceId = NamespaceId(*b"busbar.fleetcap1");

/// A fleet cap record a pre-release (1.6.0-dev) build wrote: version 2, a count no unit name is
/// attached to. Leftover custody: the build that wrote it must settle it.
const PRE_RELEASE_FLEET_RECORD: &[u8] =
    br#"{"version":2,"requests":0,"count":3,"spend":0,"units":[]}"#;

/// `rows` committed raw by the old (dev) process, beside what it already holds.
fn plant(old: &Store, rows: Vec<(NamespaceId, Vec<u8>, Vec<u8>)>) {
    let mut c = Candidate::default();
    for (ns, key, value) in rows {
        c.put.push((ns, key, SecureVec::from(value)));
    }
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
}

/// A lease row of the boot identity's node registry (`persistence/boot_identity.rs`: instance
/// `busbar.boot`, schema `busbar.node.v1`, `LeaseRow` = holder (16) ‖ expires_ms (8, BE)) at its
/// raw address, as a node of the dev build writes it.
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

/// The writer lease key of a dev node (`writer:` ‖ epoch (8, BE) ‖ writer (16)).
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

/// A store exactly as a pre-release (1.6.0 development) build at format 2 left it, with `rows`
/// beside it: its manifest (this store's own, at [`DEV_FORMAT`], no step under way) only in
/// [`DEV_MANIFEST_NS`], its first start published, and a business row. Returns the dev process's
/// store and every row planted (address and bytes), for the caller to prove each one untouched.
#[allow(clippy::type_complexity)] // one-off fixture signature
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
    // Its first start published away (absent), as `current_store` leaves it.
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
    for part in [
        crate::root::boot::PRE_RELEASE_STORE_REFUSAL,
        "pre-release",
        "nothing was written",
    ] {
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
/// namespace (so admission admits it, never with the pre-release refusal), that still carries
/// pre-release custody (a recovery head without a ledger receipt) is refused by the boot book with
/// BUSBAR-9029 BEFORE the book writes anything: no commit is attempted through the store from the
/// book's start to its refusal (no node taken, no deployment id kept, no generation advanced, no
/// journal), and the custody row reads as it was written. Red at bf4ed858a4, where the scan ran
/// after take_node, keep_deployment_id and advance_generation.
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
            &busbar_contract::json::json!({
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

/// TRIPWIRE (designer 1A-switch d1, FORMATS2): 1.6.0 has no record-format step, so the switch's
/// pre-step guards were deleted from `boot::admit_format` with nothing to guard. This fails the
/// moment a production step exists, naming what the step must restore before it ships.
#[test]
fn a_production_record_format_step_restores_the_pre_step_guards_first() {
    let format = busbar_migrate::records::RECORD_FORMAT;
    for from in 0..=format.saturating_add(1) {
        assert!(
            !busbar_migrate::records::has_step(from)
                && busbar_migrate::records::initial_cursor(from).is_none(),
            "TRIPWIRE: a production record-format step from format {from} exists. Before it \
             ships, restore in crates/busbar/src/root/boot.rs `admit_format` what FORMATS2 d1 \
             deleted (see `git show 3c3715583f:crates/busbar/src/root/boot.rs`, \
             `refuse_older_format_custody`): SW-BRICK's BUSBAR-9029 pre-release custody scan of \
             the store as it is, BEFORE the step opens \
             (`custody_leftover::leftover_custody_before_admission`, refused through \
             `boot_app::refuse_leftover_custody`, nothing written); freeze bar 1's refusal while \
             another node's lease is live (`principal_transition::node_leases_before_admission`, \
             FORMAT_MIGRATION_WAITING); LEASE's re-read of the node registry after the scan \
             (`NodeLeases::same_rows`) and its lease rows as the opening's exact predicates \
             (`Startup::with_opening_predicates`, refused when `Startup::opening_refused`); and \
             their tests, retired by name in parity rows FORMATS (`git show \
             3c3715583f:crates/busbar/src/root/tests/format_admission.rs`). Then change this test."
        );
    }
}

/// BUSBAR-9013 as published (docs/diagnostics.md "### BUSBAR-9013", docs/errors/1.6/BUSBAR-9013.md,
/// docs/operations.md "First start with several replicas"): over a dataset whose first start
/// another writer owns, has not published, and is still progressing, the boot's own Store
/// admission (`boot::admit_format`, initializing an empty store allowed, exactly as S6 calls it)
/// waits instead of taking over, logs the BUSBAR-9013 WARN naming that owner, and is admitted
/// only once the owner publishes.
///
/// (a) The captured WARN line carries `BUSBAR-9013` and `owner=<the owner's writer id>`, and no
/// takeover (BUSBAR-9014) or format-conversion (BUSBAR-9025) line.
/// (b) `admit_format` has not returned while the owner is live, before and after the owner
/// makes progress (its frozen plan changes the birth record): this process holds no admitted
/// `Startup`, so no core store, and the owner is not fenced (its publish applies).
/// (c) No listener is open while it waits. `admit_format` is the only admission of the configured
/// Store: `min3_boot::deployment_read_over` awaits it at the bootstrap walk's deployment point,
/// `min3_boot::prepare_bootstrap_over` awaits that walk and then takes the admitted `Startup`
/// ("S6 did not retain the admitted Store"), and `main.rs` `run` awaits `prepare_bootstrap`
/// before it resolves serving, assembles the listener slots and binds them (`listener_plan.binds()`
/// at the end of `run`; "Nothing binds until the end of `run`"). So while this future is still
/// pending, no code that binds a listener has run in the process: the seam asserted here, the
/// admission future not completing, is exactly "no listener bound yet".
#[test]
fn a_starter_waits_on_a_live_first_start_owner_logging_busbar_9013_with_no_listener_bound() {
    use busbar_kernel::persistence::startup::{writer_hex, Progress};
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    // The other writer: admitted over the empty dataset, it owns the first start, unpublished.
    let owner = rt.block_on(crate::root::real_store::core_over(backend.clone()));
    let first_start = owner
        .first_start()
        .expect("the first admission owns the dataset's first start");
    let owner_writer = owner.authority().expect("the owner's authority").writer;
    let owner_hex = writer_hex(&owner_writer);

    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let (waited, still_waiting, admitted) = rt.block_on(async {
        let mut admitting = Box::pin(crate::root::boot::admit_format(backend.clone(), true));
        // Several of admission's 250 ms polls: every one answers Pending on the live owner.
        let waited = tokio::time::timeout(std::time::Duration::from_millis(1_500), &mut admitting)
            .await
            .is_err();
        // The owner makes progress (its plan frozen): the waiter keeps waiting, never takes over.
        assert_eq!(
            first_start.freeze(Vec::new()).await,
            Ok(Progress::Advanced),
            "the owner's first-start plan freezes"
        );
        let still_waiting =
            tokio::time::timeout(std::time::Duration::from_millis(1_000), &mut admitting)
                .await
                .is_err();
        // The owner publishes: it was not fenced, and the waiter is admitted.
        assert_eq!(
            first_start.publish().await,
            Ok(Progress::Advanced),
            "the owner, never taken over, publishes its first start"
        );
        let admitted = tokio::time::timeout(std::time::Duration::from_secs(30), admitting)
            .await
            .expect("the waiter is admitted once the owner publishes")
            .expect("admission admits a published dataset");
        (waited, still_waiting, admitted)
    });
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);

    // (b) and so (c): admission had not returned while the owner was live.
    assert!(
        waited,
        "admission returned while another writer owned the unpublished first start: {logged}"
    );
    assert!(
        still_waiting,
        "admission returned while the first-start owner was still progressing: {logged}"
    );
    // (a) The published wait line, naming the owner.
    assert_eq!(
        logged.matches("BUSBAR-9013").count(),
        1,
        "exactly one BUSBAR-9013 line (the first wait; repeats every 10 s): {logged}"
    );
    let line = logged
        .lines()
        .find(|line| line.contains("BUSBAR-9013"))
        .expect("the BUSBAR-9013 line");
    assert!(line.contains("WARN"), "a warning: {line}");
    assert!(
        line.contains(&format!("owner={owner_hex}")),
        "names the owner {owner_hex}: {line}"
    );
    assert!(
        line.contains(&format!(
            "waiting on first start of this dataset by writer {owner_hex}"
        )),
        "{line}"
    );
    assert!(line.contains("takeover_in_s="), "{line}");
    assert!(!logged.contains("BUSBAR-9014"), "no takeover: {logged}");
    assert!(!logged.contains("BUSBAR-9025"), "{logged}");
    // Admitted after the publish, under its own writer, not the owner's.
    let core = admitted.store().expect("ordinary admission");
    assert_ne!(
        core.authority().expect("the waiter's authority").writer,
        owner_writer,
        "the waiter registered its own writer"
    );
}

/// BUSBAR-9025 as 1.6.0 publishes it (docs/diagnostics.md "### BUSBAR-9025",
/// docs/errors/1.6/BUSBAR-9025.md): a newer busbar's record-format conversion of this dataset is
/// under way (the manifest at this build's format with its tail naming the newer one, the owner as
/// its registrar, a step cursor beside it) and still progressing. The boot's own Store admission
/// (`boot::admit_format`) waits instead of refusing at once, logs one BUSBAR-9025 WARN naming the
/// owner, and is not admitted while it waits; it binds no listener then, as nothing downstream of
/// this admission (the S6 deployment read, `prepare_bootstrap`, the serving build, the listener
/// binds at the end of `main.rs` `run`) runs before it returns. This build has no record-format
/// step, so once the owner publishes the newer format admission refuses NEWER ("run that
/// version") and this process wrote nothing: no commit attempted, the owner's manifest as it
/// published it.
#[test]
fn a_starter_waits_on_a_newer_owners_live_format_conversion_with_busbar_9025_then_refuses_newer() {
    use busbar_kernel::persistence::startup::{writer_hex, RECORD_FORMAT};
    let rt = runtime();
    let backend = rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, manifest) = current_store(&rt, &backend);
    let owner = [0x9au8; 16];
    let owner_hex = writer_hex(&owner);
    let newer = RECORD_FORMAT + 1;
    // The newer owner opened its step: this build's format, the tail naming the newer one, the
    // owner as registrar, its cursor beside the manifest.
    let mut converting = manifest.clone();
    converting[48..64].copy_from_slice(&owner);
    converting[72..76].copy_from_slice(&newer.to_le_bytes());
    let mut c = Candidate::default();
    c.put
        .push((ns, key.clone(), SecureVec::from(converting.clone())));
    c.put
        .push((ns, b"step".to_vec(), SecureVec::from(b"page 0".to_vec())));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);

    let watched = std::sync::Arc::new(Watched::over(backend));
    let admitting_over: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        watched.clone();
    let (guard, captured) = crate::root::test_plugins::capture_logs();
    let mut admitting = Box::pin(crate::root::boot::admit_format(admitting_over, false));
    // Several of admission's 250 ms polls while the conversion is live.
    let first = rt.block_on(tokio::time::timeout(
        std::time::Duration::from_millis(1_500),
        &mut admitting,
    ));
    assert!(
        first.is_err(),
        "admission returned ({:?}) while a newer owner's conversion was live, instead of waiting \
         with BUSBAR-9025: {}",
        first.as_ref().ok().map(|answer| answer.as_ref().err()),
        crate::root::test_plugins::captured_text(&captured)
    );
    // The owner makes progress (its cursor advances): still waiting, nothing claimed.
    let mut c = Candidate::default();
    c.put
        .push((ns, b"step".to_vec(), SecureVec::from(b"page 1".to_vec())));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
    let still = rt.block_on(tokio::time::timeout(
        std::time::Duration::from_millis(1_000),
        &mut admitting,
    ));
    assert!(
        still.is_err(),
        "admission returned while the newer owner's conversion was still progressing: {}",
        crate::root::test_plugins::captured_text(&captured)
    );
    // The owner publishes the newer format: its records at `newer`, no tail, no cursor.
    let mut published = converting.clone();
    for at in [8, 12, 16, 20] {
        published[at..at + 4].copy_from_slice(&newer.to_le_bytes());
    }
    published[72..76].copy_from_slice(&0u32.to_le_bytes());
    let mut c = Candidate::default();
    c.put
        .push((ns, key.clone(), SecureVec::from(published.clone())));
    c.delete.push((ns, b"step".to_vec()));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);
    let refused = match rt
        .block_on(tokio::time::timeout(
            std::time::Duration::from_secs(30),
            admitting,
        ))
        .expect("admission answers once the owner publishes")
    {
        Ok(_) => panic!("admission admitted a store at a format this build does not read"),
        Err(refused) => refused,
    };
    drop(guard);
    let logged = crate::root::test_plugins::captured_text(&captured);

    for part in ["NEWER", "run that version", "nothing was written"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(
        watched.commits(),
        0,
        "this process wrote nothing: no commit attempted ({refused})"
    );
    assert_eq!(
        old.read(ns, &key).unwrap().map(|m| m.to_vec()),
        Some(published),
        "the manifest is the owner's, as it published it"
    );
    assert_eq!(
        logged.matches("BUSBAR-9025").count(),
        1,
        "exactly one BUSBAR-9025 line (the first wait; repeats every 10 s): {logged}"
    );
    let line = logged
        .lines()
        .find(|line| line.contains("BUSBAR-9025"))
        .expect("the BUSBAR-9025 line");
    assert!(line.contains("WARN"), "a warning: {line}");
    assert!(
        line.contains(&format!("owner={owner_hex}")),
        "names the owner {owner_hex}: {line}"
    );
    assert!(line.contains("since_change_s="), "{line}");
    assert!(line.contains("claim_in_s="), "{line}");
    assert!(!logged.contains("BUSBAR-9013"), "{logged}");
}

/// The store as the boot hands it to admission, under a newer owner whose conversion never stops
/// changing: every read naming the step cursor answers a cursor value no read answered before (the
/// owner commits a new step between any two polls), and every commit attempted through it is
/// counted.
struct Progressing {
    watched: Watched,
    steps: std::sync::atomic::AtomicU64,
}

impl busbar_contract::persistence::PersistenceBackend for Progressing {
    fn info(&self) -> busbar_contract::persistence::BackendInfo {
        self.watched.info()
    }
    fn read(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Read>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ReadResult> {
        Box::pin(async move {
            let cursor = request
                .addresses
                .iter()
                .position(|address| address.key == busbar_migrate::records::CURSOR_KEY);
            let answer = self.watched.read(request).await?;
            let Some(at) = cursor else {
                return Ok(answer);
            };
            Ok(match answer {
                busbar_contract::persistence::ReadResult::Values {
                    observed_at,
                    mut values,
                } => {
                    if values.get(at).is_some_and(Option::is_some) {
                        let step = self.steps.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        values[at] = Some(busbar_contract::Secret::new(
                            format!("page {step}").into_bytes(),
                        ));
                    }
                    busbar_contract::persistence::ReadResult::Values {
                        observed_at,
                        values,
                    }
                }
                other => other,
            })
        })
    }
    fn scan(
        &self,
        request: std::sync::Arc<busbar_contract::persistence::Scan>,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Page> {
        self.watched.scan(request)
    }
    fn commit(
        &self,
        candidate: busbar_contract::persistence::PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::Decision> {
        self.watched.commit(candidate, key)
    }
    fn clock(
        &self,
        dataset: busbar_contract::persistence::DatasetId,
    ) -> busbar_contract::persistence::Call<'_, busbar_contract::persistence::ClockObservation>
    {
        self.watched.clock(dataset)
    }
    fn max_commit_bytes(&self) -> Option<usize> {
        self.watched.max_commit_bytes()
    }
}

/// BUSBAR-9025's wait is bounded (docs/diagnostics.md "### BUSBAR-9025",
/// docs/errors/1.6/BUSBAR-9025.md): a newer owner whose conversion rows keep changing (its writer
/// heartbeating, a new step committed between every two polls) never stalls for the 90 s window,
/// so without a total cap the boot would wait forever. Admission waits at most
/// `NEWER_CONVERSION_WAIT_CAP` (2 x `FIRST_START_STALL`, 180 s) and then refuses NEWER exactly as
/// it does once the owner publishes: "run that version", nothing written, no commit attempted.
/// Driven on tokio's paused clock (a current-thread runtime started paused) so the 180 s are
/// virtual; the store itself runs on its own runtime. A real-time guard fails the test when the
/// wait does not end.
#[test]
fn a_newer_owners_conversion_that_never_stalls_is_waited_on_for_at_most_the_cap_then_refused_newer()
{
    use busbar_kernel::persistence::startup::{FIRST_START_STALL, RECORD_FORMAT};
    let store_rt = runtime();
    let backend = store_rt.block_on(crate::root::real_store::native_backend());
    let (old, ns, key, manifest) = current_store(&store_rt, &backend);
    let owner = [0x9bu8; 16];
    let newer = RECORD_FORMAT + 1;
    let mut converting = manifest.clone();
    converting[48..64].copy_from_slice(&owner);
    converting[72..76].copy_from_slice(&newer.to_le_bytes());
    let mut c = Candidate::default();
    c.put
        .push((ns, key.clone(), SecureVec::from(converting.clone())));
    c.put
        .push((ns, b"step".to_vec(), SecureVec::from(b"page 0".to_vec())));
    assert_eq!(old.commit(c).unwrap(), Committed::Applied);

    let progressing = std::sync::Arc::new(Progressing {
        watched: Watched::over(backend),
        steps: std::sync::atomic::AtomicU64::new(1),
    });
    let admitting_over: std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend> =
        progressing.clone();
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let paused = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("a paused current-thread runtime");
        let outcome = paused.block_on(async move {
            let started = tokio::time::Instant::now();
            let admitted = crate::root::boot::admit_format(admitting_over, false).await;
            (admitted.err(), started.elapsed())
        });
        let _ = answered.send(outcome);
    });
    let (refused, waited) = answer
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect(
            "admission never answered while the newer owner's conversion kept changing: the \
             BUSBAR-9025 wait has no total cap",
        );
    let refused = refused.expect("admission admitted a store at a format this build does not read");
    let cap = FIRST_START_STALL * 2;
    assert!(
        waited >= cap,
        "admission refused after {waited:?}, before the {cap:?} cap, while the owner's conversion \
         kept changing: {refused}"
    );
    assert!(
        waited < cap + std::time::Duration::from_secs(5),
        "admission waited {waited:?}, past the {cap:?} cap: {refused}"
    );
    for part in ["NEWER", "run that version", "nothing was written"] {
        assert!(refused.contains(part), "{part:?} missing from {refused}");
    }
    assert_eq!(
        progressing.watched.commits(),
        0,
        "this process wrote nothing: no commit attempted ({refused})"
    );
    assert_eq!(
        old.read(ns, &key).unwrap().map(|m| m.to_vec()),
        Some(converting),
        "the manifest is the owner's, untouched"
    );
}
