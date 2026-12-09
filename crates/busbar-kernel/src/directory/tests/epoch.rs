// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::Secret;
use busbar_plugin_sdk::host_side::needs::{DirNeed, NeedErr};
use busbar_plugin_sdk::need::dir;
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use tokio::sync::Notify;

use super::super::holds::empty;
use super::super::ops::{self, Cx, Sink};
use super::super::store::{self, Committed, Tx, DIR, T_GROUP, T_SUBJECT};
use super::super::{DirEvent, DirectoryEvents, HoldSet, Instance, LogEvents};

const AFTER_SCAN: u8 = 1;
const BEFORE_COMMIT: u8 = 2;

/// Interleave the real directory/CoreStore path without replacing its decisions.
struct Interleave {
    backend: Arc<dyn PersistenceBackend>,
    arm: AtomicU8,
    arrived: Notify,
    resume: Notify,
}

impl Interleave {
    async fn pause(&self, point: u8) {
        if self
            .arm
            .compare_exchange(point, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.arrived.notify_one();
            self.resume.notified().await;
        }
    }

    async fn arrived(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(5), self.arrived.notified())
            .await
            .expect("directory reached the scheduled interleave");
    }
}

impl PersistenceBackend for Interleave {
    fn info(&self) -> BackendInfo {
        self.backend.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        self.backend.read(request)
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            let page = self.backend.scan(request).await?;
            self.pause(AFTER_SCAN).await;
            Ok(page)
        })
    }
    fn commit(&self, candidate: PreparedCandidate, key: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            self.pause(BEFORE_COMMIT).await;
            self.backend.commit(candidate, key).await
        })
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.backend.clock(dataset)
    }
}

#[derive(Default)]
struct Answer {
    code: u32,
    bytes: Vec<u8>,
}

impl Sink for Answer {
    fn set(&mut self, a: u64, _b: u64) {
        self.code = a as u32;
    }
    fn put0(&mut self, bytes: &[u8]) -> Result<(), NeedErr> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    fn pair0(&mut self, _name: &[u8], _value: &[u8]) -> Result<(), NeedErr> {
        panic!("these mutation fixtures do not return pairs")
    }
    fn put1(&mut self, _bytes: &[u8]) -> Result<(), NeedErr> {
        Ok(())
    }
}

struct Fixture {
    core: Arc<crate::persistence::facade::CoreStore>,
    backend: Arc<Interleave>,
    instance: Instance,
}

impl Fixture {
    async fn new() -> Self {
        Self::build(None).await
    }

    /// `Some(n)`: a linked instance whose hold set already holds `n` principals.
    async fn build(held: Option<usize>) -> Self {
        let backend = Arc::new(Interleave {
            backend: crate::real_store::native_backend().await,
            arm: AtomicU8::new(0),
            arrived: Notify::new(),
            resume: Notify::new(),
        });
        let core = crate::real_store::core_over(backend.clone()).await;
        let mut cfg = super::cfg();
        if held.is_none() {
            cfg.link = None;
        }
        let held = held.map(|n| {
            let mut set = empty();
            for i in 0..n {
                set.insert(format!("held-{i}").into());
            }
            Arc::new(HoldSet::new(set, 1))
        });
        let instance = Instance {
            name: "directory".into(),
            scope: store::scope(&core, "fixture", "directory").expect("directory scope"),
            cfg,
            held,
            tripped: std::sync::atomic::AtomicU64::new(0),
        };
        Self {
            core,
            backend,
            instance,
        }
    }

    async fn run(&self, need: DirNeed<'_>) -> Result<Answer, NeedErr> {
        self.run_with(need, &LogEvents).await
    }

    async fn run_with(
        &self,
        need: DirNeed<'_>,
        events: &dyn DirectoryEvents,
    ) -> Result<Answer, NeedErr> {
        let mut answer = Answer::default();
        ops::run(
            &Cx {
                store: &self.core,
                inst: &self.instance,
                now: 1,
                events,
            },
            need,
            &mut answer,
        )
        .await?;
        Ok(answer)
    }

    async fn create(&self, kind: u32) -> String {
        let answer = self
            .run(DirNeed::Create {
                kind,
                state: if kind == dir::SUBJECT {
                    dir::STATE_ACTIVE
                } else {
                    0
                },
                pull: false,
                document: b"{}",
                indexes: Records::new(&[]),
            })
            .await
            .expect("create");
        assert_eq!(answer.code, dir::OK);
        String::from_utf8(answer.bytes).expect("minted id")
    }

    async fn row(&self, key: &[u8]) -> Option<Vec<u8>> {
        let mut tx = Tx::new(&self.instance.scope);
        tx.read(vec![(DIR, key.to_vec())]).await.expect("read row");
        tx.get(DIR, key).map(<[u8]>::to_vec)
    }

    async fn set_epoch(&self, value: &[u8]) {
        let mut tx = Tx::new(&self.instance.scope);
        tx.put(DIR, b"E".to_vec(), Secret::new(value.to_vec()));
        assert_eq!(tx.commit(&self.core).await, Ok(Committed::Applied));
    }
}

fn delete(id: &str) -> DirNeed<'_> {
    DirNeed::Delete {
        kind: dir::SUBJECT,
        id,
        expected_version: 0,
    }
}

fn add<'a>(group: &'a str, members: &'a Reply) -> DirNeed<'a> {
    DirNeed::Apply {
        kind: dir::GROUP,
        id: group,
        expected_version: 0,
        apply: 0,
        state: 0,
        document: &[],
        indexes: Records::new(&[]),
        members: Records::new(members.as_bytes()),
    }
}

fn member(id: &str) -> Reply {
    let mut members = Reply::new();
    members.put_text(dir::DM_ADD, id).expect("member record");
    members
}

#[tokio::test]
async fn delete_rescans_when_apply_adds_an_unseen_membership() {
    let f = Fixture::new().await;
    let subject = f.create(dir::SUBJECT).await;
    let group = f.create(dir::GROUP).await;
    let members = member(&subject);
    f.backend.arm.store(AFTER_SCAN, Ordering::SeqCst);
    let (deleted, ()) = tokio::join!(f.run(delete(&subject)), async {
        f.backend.arrived().await;
        assert_eq!(
            f.run(add(&group, &members)).await.expect("apply").code,
            dir::OK
        );
        f.backend.resume.notify_one();
    });
    assert_eq!(deleted.expect("delete").code, dir::OK);
    assert!(f
        .row(&store::record_key(T_SUBJECT, &subject))
        .await
        .is_none());
    assert!(f.row(&store::record_key(T_GROUP, &group)).await.is_some());
    assert!(f.row(&store::member_key(&group, &subject)).await.is_none());
    assert!(f.row(&store::member_count_key(&group)).await.is_none());
    assert_eq!(f.row(b"E").await, Some(4u64.to_be_bytes().to_vec()));
}

#[tokio::test]
async fn apply_rechecks_subject_when_delete_commits_first() {
    let f = Fixture::new().await;
    let subject = f.create(dir::SUBJECT).await;
    let group = f.create(dir::GROUP).await;
    let members = member(&subject);
    f.backend.arm.store(BEFORE_COMMIT, Ordering::SeqCst);
    let (applied, ()) = tokio::join!(f.run(add(&group, &members)), async {
        f.backend.arrived().await;
        assert_eq!(f.run(delete(&subject)).await.expect("delete").code, dir::OK);
        f.backend.resume.notify_one();
    });
    assert_eq!(applied.expect("apply").code, dir::INVALID);
    assert!(f.row(&store::member_key(&group, &subject)).await.is_none());
    assert!(f.row(&store::member_count_key(&group)).await.is_none());
    assert_eq!(f.row(b"E").await, Some(3u64.to_be_bytes().to_vec()));
}

#[tokio::test]
async fn absent_epoch_is_written_once_and_domain_refusal_does_not_advance_it() {
    let f = Fixture::new().await;
    assert!(f.row(b"E").await.is_none());
    assert_eq!(
        f.run(delete("missing")).await.expect("absent").code,
        dir::NOT_FOUND
    );
    assert!(f.row(b"E").await.is_none());
    let subject = f.create(dir::SUBJECT).await;
    assert_eq!(f.row(b"E").await, Some(1u64.to_be_bytes().to_vec()));
    assert_eq!(
        f.run(delete("missing")).await.expect("absent").code,
        dir::NOT_FOUND
    );
    assert_eq!(f.row(b"E").await, Some(1u64.to_be_bytes().to_vec()));
    assert_eq!(f.run(delete(&subject)).await.expect("delete").code, dir::OK);
    assert_eq!(f.row(b"E").await, Some(2u64.to_be_bytes().to_vec()));
}

#[tokio::test]
async fn concurrent_first_writers_predicate_the_absent_epoch() {
    let f = Fixture::new().await;
    f.backend.arm.store(BEFORE_COMMIT, Ordering::SeqCst);
    let (group, subject) = tokio::join!(f.create(dir::GROUP), async {
        f.backend.arrived().await;
        let subject = f.create(dir::SUBJECT).await;
        f.backend.resume.notify_one();
        subject
    });
    assert!(f.row(&store::record_key(T_GROUP, &group)).await.is_some());
    assert!(f
        .row(&store::record_key(T_SUBJECT, &subject))
        .await
        .is_some());
    assert_eq!(f.row(b"E").await, Some(2u64.to_be_bytes().to_vec()));
}

#[tokio::test]
async fn guard_release_preserves_directory_epoch() {
    let f = Fixture::new().await;
    f.create(dir::SUBJECT).await;
    ops::release(
        &Cx {
            store: &f.core,
            inst: &f.instance,
            now: 1,
            events: &LogEvents,
        },
        60,
        "admin",
    )
    .await
    .expect("guard release");
    assert_eq!(f.row(b"E").await, Some(1u64.to_be_bytes().to_vec()));
}

#[tokio::test]
async fn malformed_or_exhausted_epoch_refuses_without_domain_effects() {
    for value in [vec![0; 7], vec![0; 9], u64::MAX.to_be_bytes().to_vec()] {
        let f = Fixture::new().await;
        let subject = f.create(dir::SUBJECT).await;
        let before = f.row(&store::record_key(T_SUBJECT, &subject)).await;
        f.set_epoch(&value).await;
        assert!(matches!(
            f.run(delete(&subject)).await,
            Err(NeedErr::Unavailable)
        ));
        assert_eq!(f.row(&store::record_key(T_SUBJECT, &subject)).await, before);
        assert_eq!(f.row(b"E").await, Some(value));
    }
}

/// Records every directory event as its debug text.
#[derive(Default)]
struct Seen(std::sync::Mutex<Vec<String>>);

impl DirectoryEvents for Seen {
    fn event(&self, event: DirEvent<'_>) {
        self.0.lock().expect("events").push(format!("{event:?}"));
    }
}

fn create_group_need() -> DirNeed<'static> {
    DirNeed::Create {
        kind: dir::GROUP,
        state: 0,
        pull: false,
        document: b"{}",
        indexes: Records::new(&[]),
    }
}

/// Run one group create that loses the optimistic race exactly `conflicts` times (a competing writer commits
/// between its read and its commit); returns the outcome and the events the write raised.
async fn contended_create(conflicts: u32) -> (Result<Answer, NeedErr>, Vec<String>) {
    let f = Fixture::new().await;
    let seen = Seen::default();
    f.backend.arm.store(BEFORE_COMMIT, Ordering::SeqCst);
    let (outcome, ()) = tokio::join!(f.run_with(create_group_need(), &seen), async {
        for i in 0..conflicts {
            f.backend.arrived().await;
            f.create(dir::SUBJECT).await;
            if i + 1 < conflicts {
                f.backend.arm.store(BEFORE_COMMIT, Ordering::SeqCst);
            }
            f.backend.resume.notify_one();
        }
    });
    let events = seen.0.lock().expect("events").clone();
    (outcome, events)
}

#[tokio::test]
async fn max_attempts_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::super::MAX_ATTEMPTS, 4);
    // Three lost races: the fourth (last allowed) attempt commits.
    let (outcome, events) = contended_create(3).await;
    assert_eq!(outcome.expect("the 4th attempt commits").code, dir::OK);
    assert!(events.is_empty(), "{events:?}");
    // Four lost races: no fifth attempt, the write is Unavailable and `directory_contended` is raised.
    let (outcome, events) = contended_create(4).await;
    assert!(matches!(outcome, Err(NeedErr::Unavailable)));
    assert_eq!(events, vec![r#"Contended { instance: "directory" }"#]);
}

fn email_index(value: &str) -> Reply {
    let mut list = Reply::new();
    list.put_pair(
        busbar_plugin_sdk::records::tag::PAIR,
        "email",
        value.as_bytes(),
    )
    .expect("index record");
    list
}

async fn create_inactive(f: &Fixture, email: &str, seen: &Seen) -> u32 {
    let list = email_index(email);
    f.run_with(
        DirNeed::Create {
            kind: dir::SUBJECT,
            state: dir::STATE_INACTIVE,
            pull: false,
            document: b"{}",
            indexes: Records::new(list.as_bytes()),
        },
        seen,
    )
    .await
    .expect("create")
    .code
}

#[tokio::test]
async fn max_held_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::super::MAX_HELD, 262_144);
    let f = Fixture::build(Some(262_143)).await;
    let seen = Seen::default();
    // 262_143 held: the write that makes the 262_144th is admitted.
    assert_eq!(
        create_inactive(&f, "last@example.test", &seen).await,
        dir::OK
    );
    assert_eq!(f.instance.held.as_ref().expect("held set").len(), 262_144);
    assert!(seen.0.lock().expect("events").is_empty());
    // 262_144 held: the write that would make the 262_145th answers TOO_MANY, writes nothing, raises HeldFull.
    assert_eq!(
        create_inactive(&f, "over@example.test", &seen).await,
        dir::TOO_MANY
    );
    assert_eq!(
        *seen.0.lock().expect("events"),
        vec![r#"HeldFull { instance: "directory" }"#]
    );
    assert_eq!(f.instance.held.as_ref().expect("held set").len(), 262_144);
    let looked = f
        .run(DirNeed::Lookup {
            kind: dir::SUBJECT,
            index: "email",
            value: b"over@example.test",
        })
        .await
        .expect("lookup");
    assert_eq!(looked.code, dir::NOT_FOUND);
}

async fn lookup_code(f: &Fixture, value: &str) -> u32 {
    f.run(DirNeed::Lookup {
        kind: dir::SUBJECT,
        index: "email",
        value: value.as_bytes(),
    })
    .await
    .expect("lookup")
    .code
}

fn create_active_need(list: &Reply) -> DirNeed<'_> {
    DirNeed::Create {
        kind: dir::SUBJECT,
        state: dir::STATE_ACTIVE,
        pull: false,
        document: b"{}",
        indexes: Records::new(list.as_bytes()),
    }
}

#[tokio::test]
async fn max_index_value_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::super::store::MAX_INDEX_VALUE, 256);
    let f = Fixture::new().await;
    assert_eq!(lookup_code(&f, &"v".repeat(256)).await, dir::NOT_FOUND);
    assert_eq!(lookup_code(&f, &"v".repeat(257)).await, dir::INVALID);
    // The same bound on a created record's index value.
    let seen = Seen::default();
    let at = email_index(&"v".repeat(256));
    let over = email_index(&"v".repeat(257));
    let create = create_active_need;
    assert_eq!(
        f.run_with(create(&at), &seen).await.expect("at").code,
        dir::OK
    );
    assert_eq!(
        f.run_with(create(&over), &seen).await.expect("over").code,
        dir::INVALID
    );
}

// ---- PD-LIM2TA: the directory limits at and over their boundary, against the real constants ----

#[tokio::test]
async fn lim_max_attempts_at_limit_accepted() {
    // MAX_ATTEMPTS - 1 lost races: the last allowed attempt commits, nothing is raised.
    let (outcome, events) = contended_create(super::super::MAX_ATTEMPTS - 1).await;
    assert_eq!(
        outcome.expect("the last allowed attempt commits").code,
        dir::OK
    );
    assert!(events.is_empty(), "{events:?}");
}

#[tokio::test]
async fn lim_max_attempts_over_limit_refused() {
    // MAX_ATTEMPTS lost races: no further attempt, the write is Unavailable and contended is raised.
    let (outcome, events) = contended_create(super::super::MAX_ATTEMPTS).await;
    assert!(matches!(outcome, Err(NeedErr::Unavailable)));
    assert_eq!(events, vec![r#"Contended { instance: "directory" }"#]);
}

#[tokio::test]
async fn lim_max_held_at_limit_accepted() {
    let cap = super::super::MAX_HELD as usize;
    let f = Fixture::build(Some(cap - 1)).await;
    let seen = Seen::default();
    assert_eq!(
        create_inactive(&f, "last@example.test", &seen).await,
        dir::OK,
        "the write that makes the MAX_HELD-th hold is admitted"
    );
    assert_eq!(
        usize::try_from(f.instance.held.as_ref().expect("held set").len()).expect("fits"),
        cap
    );
    assert!(seen.0.lock().expect("events").is_empty());
}

#[tokio::test]
async fn lim_max_held_over_limit_refused() {
    let cap = super::super::MAX_HELD as usize;
    let f = Fixture::build(Some(cap)).await;
    let seen = Seen::default();
    assert_eq!(
        create_inactive(&f, "over@example.test", &seen).await,
        dir::TOO_MANY,
        "the write that would hold one more than MAX_HELD answers TOO_MANY"
    );
    assert_eq!(
        *seen.0.lock().expect("events"),
        vec![r#"HeldFull { instance: "directory" }"#]
    );
    assert_eq!(
        usize::try_from(f.instance.held.as_ref().expect("held set").len()).expect("fits"),
        cap
    );
    assert_eq!(lookup_code(&f, "over@example.test").await, dir::NOT_FOUND);
}

#[tokio::test]
async fn lim_max_index_value_at_limit_accepted() {
    let n = super::super::store::MAX_INDEX_VALUE;
    let f = Fixture::new().await;
    assert_eq!(lookup_code(&f, &"v".repeat(n)).await, dir::NOT_FOUND);
    let at = email_index(&"v".repeat(n));
    assert_eq!(
        f.run_with(create_active_need(&at), &Seen::default())
            .await
            .expect("at")
            .code,
        dir::OK
    );
    assert_eq!(lookup_code(&f, &"v".repeat(n)).await, dir::OK);
}

#[tokio::test]
async fn lim_max_index_value_over_limit_refused() {
    let n = super::super::store::MAX_INDEX_VALUE + 1;
    let f = Fixture::new().await;
    assert_eq!(lookup_code(&f, &"v".repeat(n)).await, dir::INVALID);
    let over = email_index(&"v".repeat(n));
    assert_eq!(
        f.run_with(create_active_need(&over), &Seen::default())
            .await
            .expect("over")
            .code,
        dir::INVALID
    );
}

/// An index list of one PAIR `name` = `value`.
fn lim_named_index(name: &str, value: &str) -> Reply {
    let mut list = Reply::new();
    list.put_pair(
        busbar_plugin_sdk::records::tag::PAIR,
        name,
        value.as_bytes(),
    )
    .expect("index record");
    list
}

async fn lim_lookup_named(f: &Fixture, index: &str) -> u32 {
    f.run(DirNeed::Lookup {
        kind: dir::SUBJECT,
        index,
        value: b"someone@example.test",
    })
    .await
    .expect("lookup")
    .code
}

#[tokio::test]
async fn lim_max_index_name_at_limit_accepted() {
    let name = "i".repeat(super::super::store::MAX_INDEX_NAME);
    let f = Fixture::new().await;
    assert_eq!(lim_lookup_named(&f, &name).await, dir::NOT_FOUND);
    let at = lim_named_index(&name, "someone@example.test");
    assert_eq!(
        f.run_with(create_active_need(&at), &Seen::default())
            .await
            .expect("at")
            .code,
        dir::OK
    );
    assert_eq!(lim_lookup_named(&f, &name).await, dir::OK);
}

#[tokio::test]
async fn lim_max_index_name_over_limit_refused() {
    let name = "i".repeat(super::super::store::MAX_INDEX_NAME + 1);
    let f = Fixture::new().await;
    assert_eq!(lim_lookup_named(&f, &name).await, dir::INVALID);
    let over = lim_named_index(&name, "someone@example.test");
    assert_eq!(
        f.run_with(create_active_need(&over), &Seen::default())
            .await
            .expect("over")
            .code,
        dir::INVALID
    );
}
