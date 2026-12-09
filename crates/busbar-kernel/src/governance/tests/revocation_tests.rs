// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::persistence::{
    BackendInfo, Call, ClockObservation, DatasetId, Decision, Failure, Page, PersistenceBackend,
    PreparedCandidate, Read, ReadResult, Scan,
};
use std::sync::atomic::{AtomicU8, AtomicUsize};
use std::time::Duration;
use tokio::sync::Notify;

/// Inject faults at the actual native read boundary after Startup has admitted
/// the real plugin. A stalled native future never occupies a blocking thread.
struct ReadFault {
    inner: Arc<dyn PersistenceBackend>,
    mode: AtomicU8,
    calls: AtomicUsize,
    entered: Notify,
    release: Notify,
}
impl PersistenceBackend for ReadFault {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            let mode = self.mode.load(Ordering::SeqCst);
            if mode != 0 {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.entered.notify_one();
                if mode == 1 {
                    return Err(Failure::Unavailable);
                }
                self.release.notified().await;
            }
            self.inner.read(request).await
        })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        self.inner.scan(request)
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        self.inner.commit(candidate, key)
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
}
async fn faulty_sync(now: u64) -> (Arc<ReadFault>, Arc<RevocationSync>) {
    let backend = Arc::new(ReadFault {
        inner: crate::real_store::native_backend().await,
        mode: AtomicU8::new(0),
        calls: AtomicUsize::new(0),
        entered: Notify::new(),
        release: Notify::new(),
    });
    let core = crate::real_store::core_over(backend.clone()).await;
    let rev = RevocationSync::native(
        core,
        HashSet::default(),
        now,
        crate::store::monotonic_ns(),
        Arc::new(RwLock::new(crate::governance::GovCaches {
            by_id: Default::default(),
            by_credential: Default::default(),
            ..Default::default()
        })),
        Arc::new(crate::governance::CacheOrder::default()),
    );
    (backend, rev)
}
async fn finished(rev: &RevocationSync) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while rev.inflight.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("native refresh finishes");
}

#[tokio::test(flavor = "current_thread")]
async fn a_hung_store_does_not_park_the_reactor() {
    let (backend, rev) = faulty_sync(0).await;
    backend.mode.store(2, Ordering::SeqCst);
    rev.refresh_if_stale(REVOCATION_SYNC_TTL_SECS * 100);
    tokio::time::timeout(Duration::from_secs(5), backend.entered.notified())
        .await
        .unwrap();
    // This runs on the only reactor thread while the backend read is suspended.
    tokio::time::timeout(Duration::from_secs(1), tokio::task::yield_now())
        .await
        .unwrap();
    assert!(!rev.contains("vk_whoever"));
    for window in 200..210 {
        rev.refresh_if_stale_at(0, REVOCATION_SYNC_TTL_SECS * 1_000 * window);
    }
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        1,
        "only one native refresh is in flight"
    );
    backend.mode.store(0, Ordering::SeqCst);
    backend.release.notify_one();
    finished(&rev).await;
}

#[tokio::test]
async fn a_failed_read_does_not_close_the_staleness_window() {
    let (backend, rev) = faulty_sync(0).await;
    backend.mode.store(1, Ordering::SeqCst);
    let t = REVOCATION_SYNC_TTL_SECS * 10;
    rev.refresh_if_stale(t);
    finished(&rev).await;
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert_eq!(rev.synced_at(), 0, "failure preserves last success");
    for _ in 0..50 {
        rev.refresh_if_stale(t + 1);
    }
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    rev.refresh_if_stale(t + REVOCATION_SYNC_TTL_SECS + 1);
    finished(&rev).await;
    assert_eq!(backend.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_successful_read_unions_and_closes_the_window() {
    let core = crate::real_store::core().await;
    core.identity()
        .add_denylist("vk_peer", "peer revoke")
        .await
        .unwrap();
    let rev = RevocationSync::native(
        core,
        HashSet::from_iter(["vk_local".into()]),
        0,
        crate::store::monotonic_ns(),
        Arc::new(RwLock::new(crate::governance::GovCaches {
            by_id: Default::default(),
            by_credential: Default::default(),
            ..Default::default()
        })),
        Arc::new(crate::governance::CacheOrder::default()),
    );
    let t = REVOCATION_SYNC_TTL_SECS * 10;
    rev.refresh_if_stale(t);
    finished(&rev).await;
    assert!(rev.contains("vk_peer"));
    assert!(
        rev.contains("vk_local"),
        "refresh unions local confirmed revocations"
    );
    assert_eq!(rev.synced_at(), t);
}

async fn node(core: Arc<crate::persistence::facade::CoreStore>) -> crate::governance::GovState {
    crate::governance::GovState::new_with_core(
        core,
        None,
        Some(crate::governance::signing::TokenSigner::from_secret_bytes(
            &[9; 32], "test",
        )),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn a_key_another_node_minted_rotated_or_deleted_is_seen_within_one_window() {
    let core = crate::real_store::core().await;
    let (a, b) = (node(core.clone()).await, node(core).await);
    let t0 = crate::store::now();
    let exp = t0 + REVOCATION_SYNC_TTL_SECS * 1_000;
    let window = |n| t0 + REVOCATION_SYNC_TTL_SECS * 2 * n;
    let (key, first) = a
        .mint_signed_async(crate::governance::NewKeySpec::default(), exp, t0)
        .await
        .unwrap();
    let first = first.expose(&crate::seal::lend());
    b.denylist.refresh_if_stale(window(1));
    finished(&b.denylist).await;
    assert!(b.verify_token(first, window(1), None).is_some());
    let rotated = a
        .rotate_key_outcome_async(&key.id, exp)
        .await
        .unwrap()
        .unwrap();
    let second = rotated.token.expose(&crate::seal::lend());
    b.denylist.refresh_if_stale(window(2));
    finished(&b.denylist).await;
    assert!(b.verify_token(first, window(2), None).is_none());
    assert!(b.verify_token(second, window(2), None).is_some());
    a.delete_key_outcome_async(&key.id).await.unwrap();
    b.denylist.refresh_if_stale(window(3));
    finished(&b.denylist).await;
    assert!(b.verify_token(second, window(3), None).is_none());
}

#[tokio::test]
async fn a_backwards_wall_clock_still_observes_shared_store_rotation_and_revocation() {
    let core = crate::real_store::core().await;
    let (a, b) = (node(core.clone()).await, node(core).await);
    let t0 = crate::store::now();
    let exp = t0 + 7_200;
    let rolled_back = t0 - 3_600;
    let (key, first) = a
        .mint_signed_async(crate::governance::NewKeySpec::default(), exp, t0)
        .await
        .unwrap();
    b.refresh_async().await.unwrap();
    let second = a
        .rotate_key_outcome_async(&key.id, exp)
        .await
        .unwrap()
        .unwrap()
        .token;
    assert!(b
        .verify_token(first.expose(&crate::seal::lend()), rolled_back, None)
        .is_some());
    let window_ms = REVOCATION_SYNC_TTL_SECS * 1_000;
    b.denylist.refresh_if_stale_at(rolled_back, window_ms);
    finished(&b.denylist).await;
    assert!(b
        .verify_token(first.expose(&crate::seal::lend()), rolled_back, None)
        .is_none());
    assert!(b
        .verify_token(second.expose(&crate::seal::lend()), rolled_back, None)
        .is_some());
    assert_eq!(b.denylist.synced_at(), rolled_back);
    a.revoke_async(&key.id, "peer revoke after clock correction")
        .await
        .unwrap();
    b.denylist.refresh_if_stale_at(rolled_back, window_ms * 2);
    finished(&b.denylist).await;
    assert!(b
        .verify_token(second.expose(&crate::seal::lend()), rolled_back, None)
        .is_none());
    assert!(b.denylist.contains(&key.id));
}

/// A node that serves no request while a peer revokes a key refuses that key on its first request
/// after the quiet spell: the set it judges by is at most about two windows old (the promise in
/// docs/admin-api.md), never the set it held when it went quiet.
#[tokio::test]
async fn an_idle_node_refuses_a_peer_revoked_key_on_its_first_request() {
    let core = crate::real_store::core().await;
    let (a, b) = (node(core.clone()).await, node(core).await);
    let t0 = crate::store::now();
    let (key, token) = a
        .mint_signed_async(crate::governance::NewKeySpec::default(), t0 + 7_200, t0)
        .await
        .unwrap();
    b.refresh_async().await.unwrap();
    let token = token.expose(&crate::seal::lend());
    assert!(b.verify_token(token, crate::store::now(), None).is_some());
    a.revoke_async(&key.id, "peer revoke while b is idle")
        .await
        .unwrap();
    // No request reaches `b` for longer than two windows.
    tokio::time::sleep(Duration::from_secs(REVOCATION_SYNC_TTL_SECS * 2 + 1)).await;
    assert!(
        b.verify_token(token, crate::store::now(), None).is_none(),
        "the first request after an idle spell was judged against the revocations of before it"
    );
}

#[tokio::test]
async fn failed_refreshes_under_a_regressing_clock_are_rate_limited_by_monotonic_age() {
    let (backend, rev) = faulty_sync(10_000).await;
    backend.mode.store(1, Ordering::SeqCst);
    let window_ms = REVOCATION_SYNC_TTL_SECS * 1_000;
    rev.refresh_if_stale_at(6_400, window_ms);
    finished(&rev).await;
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    for n in 1..100 {
        rev.refresh_if_stale_at(6_400 - n, window_ms + n);
    }
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    rev.refresh_if_stale_at(6_000, window_ms * 2);
    finished(&rev).await;
    assert_eq!(backend.calls.load(Ordering::SeqCst), 2);
    assert_eq!(rev.synced_at(), 10_000);
}

/// A revocation cuts exactly the connections watching its subject, a watch made after the
/// subject is already revoked cuts at once, and a dropped watch (its request ended) is off the
/// subject's list: nothing is cut for it and nothing of it is kept.
#[tokio::test]
async fn a_revocation_cuts_only_the_connections_watching_its_subject() {
    let (_backend, rev) = faulty_sync(0).await;
    let (revoked, kept, ended) = (
        Arc::new(RevocationCut::default()),
        Arc::new(RevocationCut::default()),
        Arc::new(RevocationCut::default()),
    );
    let _revoked_watch = rev.watch("vk_revoked", None, None, &revoked);
    let _kept_watch = rev.watch("vk_kept", None, None, &kept);
    drop(rev.watch("vk_revoked", None, None, &ended));

    rev.insert("vk_revoked");

    let (subject, why) = tokio::time::timeout(Duration::from_secs(5), revoked.revoked())
        .await
        .expect("the watching connection is cut");
    assert_eq!(subject, "vk_revoked");
    assert_eq!(why, CutReason::Revoked);
    assert_eq!(kept.revoked_subject(), None, "another subject's connection");
    assert_eq!(
        ended.revoked_subject(),
        None,
        "a request that already ended"
    );
    assert!(
        !rev.watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key("vk_revoked"),
        "the fired subject's list is gone"
    );

    let late = Arc::new(RevocationCut::default());
    let _late_watch = rev.watch("vk_revoked", None, None, &late);
    assert_eq!(
        late.revoked_subject(),
        Some("vk_revoked"),
        "a request admitted on an already revoked subject is cut at once"
    );
}

/// THE HELD WAIT: a connection's supervisor holds ONE wait on its cut across its loop passes, so
/// the timer for the earliest admitted expiry is armed once, not on every pass. A request that
/// ends while the wait is armed for its expiry takes that expiry with it: when its moment comes
/// the connection is not cut for it, and the same wait goes on to the next live request's expiry
/// and cuts there, as expired.
#[tokio::test]
async fn a_held_wait_cuts_only_at_an_expiry_still_listed() {
    let cut = RevocationCut::default();
    let now = crate::store::now();
    // Unix seconds: at least one whole second ahead for the request that ends, three for the
    // one that stays.
    cut.expire_at(1, "vk_ended", now + 2);
    cut.expire_at(2, "vk_live", now + 4);
    let mut wait = std::pin::pin!(cut.revoked());
    assert!(
        tokio::time::timeout(Duration::from_millis(100), wait.as_mut())
            .await
            .is_err(),
        "nothing is cut before any expiry"
    );
    // The first request ends (its watch is dropped) while the wait is armed for its expiry.
    cut.forget_expiry(1);
    let (subject, why) = tokio::time::timeout(Duration::from_secs(8), wait.as_mut())
        .await
        .expect("the live request's expiry cuts the connection");
    assert_eq!(
        (subject, why),
        ("vk_live", CutReason::Expired),
        "the connection was cut for an expiry whose request had already ended"
    );
    assert!(
        crate::store::now() >= now + 3,
        "cut at the live request's expiry, not before it"
    );
}

/// The text of every event the thread logged, `name=value` per field.
#[derive(Clone, Default)]
struct Heard(Arc<std::sync::Mutex<String>>);

struct HeardFields<'a>(&'a mut String);

impl tracing::field::Visit for HeardFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Heard {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        event.record(&mut HeardFields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
}

fn listening() -> (Heard, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let heard = Heard::default();
    let guard =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(heard.clone()));
    (heard, guard)
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_resync_logs_busbar_8002() {
    let (heard, _guard) = listening();
    let (backend, rev) = faulty_sync(0).await;
    backend.mode.store(1, Ordering::SeqCst);
    assert!(!heard.0.lock().unwrap().contains("BUSBAR-8002"));
    rev.refresh_if_stale(REVOCATION_SYNC_TTL_SECS * 10);
    finished(&rev).await;
    let text = heard.0.lock().unwrap().clone();
    assert!(text.contains("diag=BUSBAR-8002"), "{text}");
    assert!(!text.contains("BUSBAR-8001"), "{text}");
}

#[tokio::test(flavor = "current_thread")]
async fn a_resync_still_outstanding_from_an_earlier_window_logs_busbar_8001() {
    let (heard, _guard) = listening();
    let (backend, rev) = faulty_sync(0).await;
    backend.mode.store(2, Ordering::SeqCst);
    rev.refresh_if_stale(REVOCATION_SYNC_TTL_SECS * 100);
    tokio::time::timeout(Duration::from_secs(5), backend.entered.notified())
        .await
        .unwrap();
    assert!(!heard.0.lock().unwrap().contains("BUSBAR-8001"));
    rev.refresh_if_stale_at(0, REVOCATION_SYNC_TTL_SECS * 1_000 * 200);
    let text = heard.0.lock().unwrap().clone();
    assert!(text.contains("diag=BUSBAR-8001"), "{text}");
    backend.mode.store(0, Ordering::SeqCst);
    backend.release.notify_one();
    finished(&rev).await;
}

#[derive(Clone, Default)]
struct Said(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Said {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Said {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Log to a buffer on this thread until the guard drops; the runtime of these tests is one thread.
fn f3_listening() -> (tracing::subscriber::DefaultGuard, Said) {
    let said = Said::default();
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

#[tokio::test(flavor = "current_thread")]
async fn a_resync_still_outstanding_from_an_earlier_window_warns_busbar_8001() {
    let (backend, rev) = faulty_sync(0).await;
    backend.mode.store(2, Ordering::SeqCst);
    rev.refresh_if_stale(REVOCATION_SYNC_TTL_SECS * 100);
    tokio::time::timeout(Duration::from_secs(5), backend.entered.notified())
        .await
        .unwrap();
    let (_guard, said) = f3_listening();
    rev.refresh_if_stale_at(0, REVOCATION_SYNC_TTL_SECS * 1_000 * 200);
    let text = said.text();
    assert_eq!(text.matches("diag=BUSBAR-8001").count(), 1, "{text:?}");
    assert!(text.contains("WARN"), "{text:?}");
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        1,
        "the outstanding re-sync is not started a second time"
    );
    backend.mode.store(0, Ordering::SeqCst);
    backend.release.notify_one();
    finished(&rev).await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_failed_denylist_resync_keeps_known_revocations_and_warns_busbar_8002() {
    let backend = Arc::new(ReadFault {
        inner: crate::real_store::native_backend().await,
        mode: AtomicU8::new(0),
        calls: AtomicUsize::new(0),
        entered: Notify::new(),
        release: Notify::new(),
    });
    let core = crate::real_store::core_over(backend.clone()).await;
    backend.mode.store(1, Ordering::SeqCst);
    let rev = RevocationSync::native(
        core,
        HashSet::from_iter(["vk_known".into()]),
        0,
        crate::store::monotonic_ns(),
        Arc::new(RwLock::new(crate::governance::GovCaches {
            by_id: Default::default(),
            by_credential: Default::default(),
            ..Default::default()
        })),
        Arc::new(crate::governance::CacheOrder::default()),
    );
    let (_guard, said) = f3_listening();
    rev.refresh_if_stale(REVOCATION_SYNC_TTL_SECS * 10);
    finished(&rev).await;
    assert!(
        rev.contains("vk_known"),
        "a failed re-sync keeps the revocations the node knew"
    );
    let text = said.text();
    assert_eq!(text.matches("diag=BUSBAR-8002").count(), 1, "{text:?}");
    assert!(text.contains("WARN"), "{text:?}");
    assert!(
        text.contains("error="),
        "the warn carries the error: {text:?}"
    );
}
