// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn shared(store: Arc<busbar_kernel::persistence::facade::CoreStore>) -> Arc<Shared> {
    Arc::new(Shared::new(Arc::new(
        ScopedStore::host_private(store, "oauth-as", Shared::schemas()).unwrap(),
    )))
}

fn client(id: &str) -> Client {
    Client {
        client_id: ClientId::new(id),
        auth: oauth_as::client::ClientAuth::Public,
        grant_types: vec![oauth_as::grant::GrantType::AuthorizationCode],
        redirect_uris: vec!["https://app.example/cb".into()],
        allowed_scopes: oauth_as::scope::ScopeSet::default(),
        default_scopes: oauth_as::scope::ScopeSet::default(),
        name: Some(id.into()),
        registration: None,
    }
}

/// The racers of one `take_*` race in the storage contract.
const RACERS: usize = 8;

/// The waker a racer leaves at the harness's rendezvous gate while it is held there.
///
/// The gate holds the only clone of it, so once the racer's first poll has returned, the next
/// wake of it is the gate opening (the gate wakes every waker left with it, from inside the poll
/// of the racer that arrives last).
struct LeftAtTheGate {
    wakes: std::sync::atomic::AtomicUsize,
    woken: tokio::sync::Notify,
}

impl std::task::Wake for LeftAtTheGate {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.woken.notify_one();
    }
}

/// A spawner under which no racer of a race can run out of the harness's gate budget, and the
/// racers still meet in the store at the same moment.
///
/// The harness's gate (`oauth-as` 1.1.0, `storage_conformance::GateWait`) does not wait for the
/// others to arrive: a racer that is not the last to arrive wakes itself and is polled again, and
/// gives up after a fixed number of polls (`GATE_POLL_BUDGET`), after which the run reports
/// `harness/race_setup` ("the racers never overlapped"). A spawned racer spends that budget as
/// fast as its worker thread polls it, well inside one scheduler time slice, so it runs out
/// whenever the host leaves the last racer unpolled for that long. On a small, loaded runner that
/// is common, and no pause on the test thread prevents it.
///
/// So the racers are polled by hand, in two steps, and the gate's budget is never counted down:
///
/// 1. Every racer of a race but the last handed over is polled exactly once, with a waker of its
///    own. The gate is each racer's first await, so that poll counts the racer in at the gate and
///    leaves that waker with the gate. It cannot open the gate: the last racer has not been
///    polled. The racer is then held, unpolled, having spent one poll of its budget whatever the
///    core count, the load or the order the runtime runs the tasks in.
/// 2. When all of those are counted in (a barrier of `racers` tasks), the last racer is polled
///    for the first time. It is the last to arrive, so that poll opens the gate, and the gate
///    wakes every waker left with it before the last racer goes on into the store. Each held
///    racer goes on, as an ordinary task of the multi-threaded runtime, when the gate wakes it:
///    its second poll finds the gate open. So every racer is released by the gate itself, at the
///    moment it opens, and the race in the store is a parallel one.
///
/// The harness runs one race at a time and hands exactly `racers` tasks over for each, so every
/// `racers` hand-overs are one race and each barrier generation is one race.
fn counted_in_then_released_by_the_gate(
    racers: usize,
) -> impl Fn(oauth_as::storage_conformance::Task) + Send + Sync + 'static {
    use std::sync::atomic::Ordering;

    let counted_in = Arc::new(tokio::sync::Barrier::new(racers));
    let handed = std::sync::atomic::AtomicUsize::new(0);
    move |mut task| {
        let counted_in = Arc::clone(&counted_in);
        let arrives_last = (handed.fetch_add(1, Ordering::SeqCst) + 1).is_multiple_of(racers);
        tokio::spawn(async move {
            if arrives_last {
                counted_in.wait().await;
                task.await;
                return;
            }
            let left = Arc::new(LeftAtTheGate {
                wakes: std::sync::atomic::AtomicUsize::new(0),
                woken: tokio::sync::Notify::new(),
            });
            let waker = std::task::Waker::from(Arc::clone(&left));
            let first = std::future::Future::poll(
                task.as_mut(),
                &mut std::task::Context::from_waker(&waker),
            );
            // The gate's wake of the racer itself, made inside that poll: not the gate opening.
            let own_wakes = left.wakes.load(Ordering::SeqCst);
            counted_in.wait().await;
            if first.is_ready() {
                return;
            }
            while left.wakes.load(Ordering::SeqCst) == own_wakes {
                left.woken.notified().await;
            }
            task.await;
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_backed_server_holds_the_storage_contract() {
    let conformance = oauth_as::storage_conformance::StorageConformance::new(|| async {
        SharedStorage::new(shared(crate::testkit::memory_store().await))
    })
    .racers(RACERS)
    .with_spawn(counted_in_then_released_by_the_gate(RACERS));
    let violations = tokio::time::timeout(std::time::Duration::from_secs(30), conformance.run())
        .await
        .expect("the storage conformance fixture must finish its races");
    assert!(violations.is_empty(), "{violations:#?}");
}

#[tokio::test]
async fn native_records_exceed_the_plane_bound_and_survive_reopen() {
    let store = crate::testkit::memory_store().await;
    let a = SharedStorage::new(shared(store.clone()));
    let mut value = client("large");
    value.name = Some("x".repeat(8192));
    a.put_client(value.clone()).await.unwrap();
    let b = SharedStorage::new(shared(store));
    assert_eq!(
        *b.get_client(&value.client_id).await.unwrap().unwrap(),
        value
    );
}

#[tokio::test]
async fn signing_key_is_shared_between_fresh_owners() {
    let store = crate::testkit::memory_store().await;
    let custody = crate::testkit::custody();
    assert_eq!(
        shared(store.clone())
            .signing_key(|| Ok(vec![1, 2, 3]), &custody)
            .await
            .unwrap(),
        vec![1, 2, 3]
    );
    assert_eq!(
        shared(store)
            .signing_key(|| panic!("existing key must be read"), &custody)
            .await
            .unwrap(),
        vec![1, 2, 3]
    );
}

/// Designer 2A-sec-A 16:17 B1: the issuer's kept signing key is sealed state its owner answers for
/// in core's at-rest re-wrap pass. Kept under OLD and re-wrapped while NEW rotates in with OLD as
/// previous, it opens under NEW alone, so the reload or boot that then drops OLD still builds.
#[tokio::test]
async fn the_rewrap_pass_reseals_the_kept_signing_key_under_the_new_key() {
    use busbar_kernel::governance::at_rest::AtRestKeys;
    let store = crate::testkit::memory_store().await;
    let old = AtRestKeys::new(&[1; 32], None);
    let rotating = Arc::new(AtRestKeys::new(&[2; 32], Some(&[1; 32])));
    let new = AtRestKeys::new(&[2; 32], None);
    let kept = shared(store.clone())
        .signing_key(|| Ok(vec![1, 2, 3]), &old)
        .await
        .unwrap();
    assert_eq!(
        crate::issuer::seam_rewrap(store.clone(), rotating.clone()).await,
        Ok(true),
        "the kept key sealed under the previous at-rest key is re-sealed under the current one"
    );
    assert_eq!(
        shared(store.clone())
            .signing_key(|| panic!("the kept key must be read"), &new)
            .await,
        Ok(kept),
        "with the previous key dropped, the kept signing key still opens"
    );
    assert_eq!(
        crate::issuer::seam_rewrap(store, rotating).await,
        Ok(false),
        "nothing is left on the previous key"
    );
}

/// The kept signing key row an earlier build (or a store writer) wrote in the clear: `plain` is
/// the key's base64 PKCS#8 document.
async fn plant_plain_key(store: &Arc<busbar_kernel::persistence::facade::CoreStore>, plain: &str) {
    shared(store.clone())
        .submit(Shared::candidate(
            crate::shared::atomic_schema("key"),
            "signing",
            None,
            plain.as_bytes().to_vec(),
        ))
        .await
        .expect("the plain row is written");
}

/// F3 SECAUDIT U1: a kept signing key in the clear is sealed by core's at-rest re-seal pass while
/// the boot has not yet decided the plain refusal. Once custody refuses plain, a plain key (one a
/// store writer planted, to sign tokens with a key he knows) is refused by the pass and by the
/// build (BUSBAR-8039), and stays as it is: never sealed, never used.
#[tokio::test]
async fn a_plain_kept_signing_key_is_refused_once_plain_is_refused() {
    use base64::Engine as _;
    let der = crate::signer::Es256Key::generate_pkcs8().expect("generate a key");
    let plain = base64::engine::general_purpose::STANDARD.encode(&der);

    let legacy = crate::testkit::memory_store().await;
    plant_plain_key(&legacy, &plain).await;
    assert_eq!(
        crate::issuer::seam_rewrap(legacy.clone(), Arc::new(crate::testkit::custody())).await,
        Ok(true),
        "the pass seals a key an earlier build kept in the clear"
    );
    let row = shared(legacy).kept_signing_row().await.unwrap().unwrap();
    let row = String::from_utf8(row).unwrap();
    assert!(busbar_kernel::governance::at_rest::sealed_kid(&row).is_some());

    let store = crate::testkit::memory_store().await;
    plant_plain_key(&store, &plain).await;
    let custody = crate::testkit::custody();
    custody.refuse_plain();
    let custody = Arc::new(custody);
    assert!(
        crate::issuer::seam_rewrap(store.clone(), custody.clone())
            .await
            .is_err(),
        "the pass sealed a planted plain key"
    );
    let refusal = shared(store.clone())
        .signing_key(|| panic!("a kept key is read, never minted over"), &custody)
        .await
        .expect_err("a planted plain key was adopted");
    assert!(refusal.contains("BUSBAR-8039"), "{refusal}");
    assert_eq!(
        shared(store).kept_signing_row().await.unwrap(),
        Some(plain.into_bytes()),
        "the planted key was sealed"
    );
}

#[tokio::test]
async fn ambiguous_record_commit_settles_the_original_candidate() {
    let backend = Arc::new(crate::testkit::MemoryBackend::default());
    let store = crate::testkit::memory_store_on(backend.clone()).await;
    let s = shared(store.clone());
    crate::testkit::lose_next_reply(&backend);
    let a = SharedStorage::new(s.clone());
    let value = client("unknown");
    assert!(a.put_client(value.clone()).await.is_err());
    assert!(!s.pending.lock().unwrap().is_empty());
    assert_eq!(
        *a.get_client(&value.client_id).await.unwrap().unwrap(),
        value
    );
    assert!(s.pending.lock().unwrap().is_empty());
    let b = SharedStorage::new(shared(store));
    assert!(b.get_client(&value.client_id).await.unwrap().is_some());
}

#[tokio::test]
async fn native_claim_expiry_and_single_use_apply_across_fresh_owners() {
    let store = crate::testkit::memory_store().await;
    let a = shared(store.clone());
    let b = shared(store);
    assert!(!a
        .claim("replay", "expired", now_secs().saturating_sub(1))
        .await
        .unwrap());
    let until = now_secs() + 60;
    let (first, second) = tokio::join!(
        a.claim("replay", "once", until),
        b.claim("replay", "once", until)
    );
    assert_eq!(
        [first.unwrap(), second.unwrap()]
            .into_iter()
            .filter(|won| *won)
            .count(),
        1
    );
}

#[tokio::test]
async fn ambiguous_claim_is_retried_with_its_original_expiry() {
    let backend = Arc::new(crate::testkit::MemoryBackend::default());
    let s = shared(crate::testkit::memory_store_on(backend.clone()).await);
    let expiry = now_secs() + 60;
    crate::testkit::lose_next_reply(&backend);
    assert!(s.claim("spent", "single", expiry).await.is_err());
    assert!(s.claim("spent", "single", expiry + 1).await.is_err());
    assert!(s.claim("spent", "single", expiry).await.unwrap());
    assert!(!s.claim("spent", "single", expiry).await.unwrap());
}

#[tokio::test]
async fn cancelled_record_submission_retains_original_request() {
    let backend = Arc::new(crate::testkit::MemoryBackend::default());
    let s = shared(crate::testkit::memory_store_on(backend.clone()).await);
    let value = client("cancelled");
    backend
        .hang
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let storage = SharedStorage::new(s.clone());
    {
        let mut write = Box::pin(storage.put_client(value.clone()));
        assert!(futures::poll!(&mut write).is_pending());
    }
    assert!(!s.pending.lock().unwrap().is_empty());
    backend
        .hang
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        *storage.get_client(&value.client_id).await.unwrap().unwrap(),
        value
    );
    assert!(s.pending.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_claim_retains_original_expiry_and_native_candidate() {
    let backend = Arc::new(crate::testkit::MemoryBackend::default());
    let s = shared(crate::testkit::memory_store_on(backend.clone()).await);
    let expiry = now_secs() + 60;
    backend
        .hang
        .store(true, std::sync::atomic::Ordering::SeqCst);
    {
        let mut claim = Box::pin(s.claim("spent", "cancelled", expiry));
        assert!(futures::poll!(&mut claim).is_pending());
    }
    backend
        .hang
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(s.claim("spent", "cancelled", expiry + 1).await.is_err());
    assert!(s.claim("spent", "cancelled", expiry).await.unwrap());
    assert!(!s.claim("spent", "cancelled", expiry).await.unwrap());
}

#[tokio::test]
async fn prior_logical_cell_boundary_remains_writable_and_scannable() {
    let shared = shared(crate::testkit::memory_store().await);
    let schema = atomic_schema("key");
    assert_eq!(
        shared
            .submit(Shared::candidate(
                schema,
                "boundary",
                None,
                vec![b'x'; MAX_LOGICAL_CELL_BYTES]
            ))
            .await
            .unwrap(),
        Decision::Applied
    );
    let page = shared.store.page(schema, b"", None).await.unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(
        page.rows[0].1.expose(&busbar_kernel::seal::lend()).len(),
        MAX_LOGICAL_CELL_BYTES
    );
    assert!(shared
        .submit(Shared::candidate(
            schema,
            "oversize",
            None,
            vec![b'x'; MAX_LOGICAL_CELL_BYTES + 1]
        ))
        .await
        .is_err());
    assert!(shared
        .store
        .get(schema, b"oversize")
        .await
        .unwrap()
        .is_none());
}

/// A stake row's nonce rides on the stack-built spend token: one this store writes (32 hex
/// digits) is spent; a stored one longer than the token holds (65 bytes) is refused with an error,
/// never spent.
#[tokio::test]
async fn a_stake_spends_with_a_written_nonce_and_refuses_an_overlong_one() {
    let shared = shared(crate::testkit::memory_store().await);
    let until = now_secs() + 60;
    for (session, nonce) in [("s-ok", "a".repeat(32)), ("s-long", "b".repeat(65))] {
        let id = StakeId::of(session, &crate::consent::Key::of("key"));
        let row = StakeRow {
            approve: true,
            until,
            id: id.as_str().to_owned(),
            nonce,
        };
        shared.put("stake", id.as_str(), &row).await.unwrap();
    }
    assert_eq!(
        shared
            .spend("s-ok", &crate::consent::Key::of("key"))
            .await
            .unwrap(),
        Some(true)
    );
    let refused = shared
        .spend("s-long", &crate::consent::Key::of("key"))
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("nonce is longer than any this store writes"),
        "{refused}"
    );
}

/// A pushed request as the PAR endpoint stores it, or (`live` false) the spent marker oauth-as
/// leaves under the same key once the handle is used (RFC 9126 s4, s7.3): the record with every
/// authorization parameter stripped, so no `response_type`, keeping its client, redirect URI,
/// `state` and deadline.
fn pushed_record(request_uri: &str, live: bool) -> PushedAuthorizationRequest {
    let mut record = PushedAuthorizationRequest::new(
        request_uri,
        ClientId::new("par-client"),
        SystemTime::now() + Duration::from_secs(60),
    );
    record.pushed_at = SystemTime::now();
    record.redirect_uri = Some("https://app.example/cb".into());
    record.state = Some("s1".into());
    if live {
        record.response_type = Some("code".into());
        record.scope = Some("read".into());
        record.code_challenge = Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into());
        record.code_challenge_method = Some("S256".into());
    }
    record
}

/// The consent gate asks `pushed` whether a handle is a PENDING request before it offers a consent
/// screen. A live handle is one; the spent marker of a used handle is not, whatever its deadline:
/// there is nothing in it to consent to, and offering a second consent screen for a replayed
/// handle is exactly what RFC 9126 s4 refuses.
#[tokio::test]
async fn a_spent_pushed_request_is_no_pending_request() {
    let shared = shared(crate::testkit::memory_store().await);
    let storage = SharedStorage::new(shared.clone());
    let live = "urn:ietf:params:oauth:request_uri:live";
    let spent = "urn:ietf:params:oauth:request_uri:spent";
    for record in [pushed_record(live, true), pushed_record(spent, false)] {
        assert!(matches!(
            storage.put_pushed_authorization_request(record).await,
            Ok(WriteOutcome::Applied)
        ));
    }
    assert!(
        shared.pushed(live).await.unwrap().is_some(),
        "a live pushed request is pending"
    );
    assert!(
        shared.pushed(spent).await.unwrap().is_none(),
        "the spent marker of a used request_uri is no pending request"
    );
}

/// A stake's nonce of exactly 64 bytes still rides on the spend token and is spent; a 65-byte one
/// is refused with an error, never spent.
#[tokio::test]
async fn stake_nonce_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(STAKE_NONCE_MAX, 64);
    let shared = shared(crate::testkit::memory_store().await);
    let until = now_secs() + 60;
    for (session, nonce) in [("s-at", "a".repeat(64)), ("s-over", "b".repeat(65))] {
        let id = StakeId::of(session, &crate::consent::Key::of("key"));
        let row = StakeRow {
            approve: true,
            until,
            id: id.as_str().to_owned(),
            nonce,
        };
        shared.put("stake", id.as_str(), &row).await.unwrap();
    }
    assert_eq!(
        shared
            .spend("s-at", &crate::consent::Key::of("key"))
            .await
            .unwrap(),
        Some(true),
        "a 64-byte nonce is spent"
    );
    let refused = shared
        .spend("s-over", &crate::consent::Key::of("key"))
        .await
        .unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("nonce is longer than any this store writes"),
        "a 65-byte nonce is refused: {refused}"
    );
}

/// Whether a cell written at `t0` is still live after a sweep-style retire offered at `t0 + age`:
/// a cell is retired only once it is older than the version claim plus the clock skew.
async fn kept_at_age(age: u64) -> bool {
    let shared = shared(crate::testkit::memory_store().await);
    let id = digest("a-cell-of-some-age");
    let t0 = now_secs();
    shared
        .cas_cell::<SubjectIndex, ()>(SUBJECT_INDEX, id.as_str(), t0, |_, _| Ok(Swap::Write(())))
        .await
        .expect("the cell is written");
    shared
        .cas_cell::<SubjectIndex, ()>(SUBJECT_INDEX, id.as_str(), t0 + age, |_, _| {
            Ok(Swap::Retire((), false))
        })
        .await
        .expect("the retire is judged");
    let raw = shared
        .authority(SUBJECT_INDEX, &id)
        .await
        .expect("the row reads")
        .expect("the row is present, live or retired");
    authority_body(&raw).expect("a valid row").is_some()
}

#[tokio::test]
async fn retire_after_secs_holds_at_its_boundary() {
    assert_eq!(RETIRE_AFTER_SECS, VERSION_CLAIM_SECS + CLOCK_SKEW_SECS);
    assert_eq!(RETIRE_AFTER_SECS, 150);
    assert!(kept_at_age(150).await, "a cell 150 s old is kept");
    assert!(!kept_at_age(151).await, "a cell 151 s old is retired");
}

/// The version claim (120 s) is what a retire waits out, together with the 30 s clock skew: a cell
/// 120 + 30 s old is kept, one second older it is retired.
#[tokio::test]
async fn version_claim_secs_holds_at_its_boundary() {
    assert_eq!(VERSION_CLAIM_SECS, 120);
    assert!(
        kept_at_age(120 + 30).await,
        "inside the version claim and skew"
    );
    assert!(
        !kept_at_age(120 + 30 + 1).await,
        "past the version claim and skew"
    );
}

/// The clock skew (30 s) is what a retire waits out past the 120 s version claim: a cell 120 + 30 s
/// old is kept, one second older it is retired.
#[tokio::test]
async fn clock_skew_secs_fires_at_its_published_value() {
    assert_eq!(CLOCK_SKEW_SECS, 30);
    assert!(kept_at_age(120 + 30).await, "inside the skew");
    assert!(!kept_at_age(120 + 30 + 1).await, "past the skew");
}

/// One compare-and-swap of a cell, every attempt of which but the last `lost` is beaten by a rival
/// write of the same cell between its read and its submit: how many attempts it made and how it
/// ended.
async fn swap_losing(lost: u32) -> (u32, Result<(), StorageError>) {
    let store = crate::testkit::memory_store().await;
    let own = shared(store.clone());
    let rival = shared(store);
    let id = digest("a-contended-cell");
    tokio::spawn(async move {
        let mut attempts = 0u32;
        let outcome = own
            .cas_cell::<SubjectIndex, ()>(SUBJECT_INDEX, id.as_str(), now_secs(), |_, _| {
                attempts += 1;
                if attempts <= lost {
                    tokio::task::block_in_place(|| {
                        tokio::runtime::Handle::current().block_on(
                            rival.cas_cell::<SubjectIndex, ()>(
                                SUBJECT_INDEX,
                                id.as_str(),
                                now_secs(),
                                |_, _| Ok(Swap::Write(())),
                            ),
                        )
                    })?;
                }
                Ok(Swap::Write(()))
            })
            .await;
        (attempts, outcome)
    })
    .await
    .expect("the swap ran")
}

/// A swap beaten 63 times still lands on its 64th attempt; beaten 64 times it gives up after
/// exactly 64 attempts, saying so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn swap_attempts_admits_n_and_refuses_n_plus_one() {
    assert_eq!(SWAP_ATTEMPTS, 64);
    let (attempts, outcome) = swap_losing(63).await;
    assert_eq!(attempts, 64, "the 64th attempt is made");
    assert!(outcome.is_ok(), "the 64th attempt lands: {outcome:?}");
    let (attempts, outcome) = swap_losing(64).await;
    assert_eq!(attempts, 64, "no 65th attempt is made");
    let refused = outcome.expect_err("64 lost attempts give up");
    assert!(
        refused
            .to_string()
            .contains("no version won in 64 attempts"),
        "{refused}"
    );
}
