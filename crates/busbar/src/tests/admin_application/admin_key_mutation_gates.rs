// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::json::JsonContainerTrait as _;
use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::persistence::*;
use busbar_kernel::governance::NewKeySpec;
use std::sync::Arc;

/// The rendezvous a [`GatedKeyStore`] holds the first key mutation after it is armed at: entered,
/// parked until released, and its id reported once it landed.
struct KeyGate {
    armed: std::sync::atomic::AtomicBool,
    entered: tokio::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    landed: tokio::sync::mpsc::Sender<String>,
}

/// The served Store's backend with its first key mutation after arming parked at a [`KeyGate`].
struct GatedKeyStore {
    inner: Arc<dyn PersistenceBackend>,
    gate: Arc<KeyGate>,
}
impl PersistenceBackend for GatedKeyStore {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move { self.inner.read(request).await })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move { self.inner.scan(request).await })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            let gated = key_mutation(&candidate)
                && self
                    .gate
                    .armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst);
            let id = candidate.candidate().mutations.iter().find_map(|mutation| {
                let Mutation::Put { address, value } = mutation else {
                    return None;
                };
                if !identity_key(address) {
                    return None;
                }
                let row = json::parse_value(value.expose(&busbar_kernel::seal::lend())).ok()?;
                row["record"]["id"].as_str().map(str::to_string)
            });
            if gated {
                let _ = self.gate.entered.try_send(());
                let receiver = self.gate.release.lock().unwrap().take();
                if let Some(receiver) = receiver {
                    while matches!(
                        receiver.try_recv(),
                        Err(std::sync::mpsc::TryRecvError::Empty)
                    ) {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
            }
            let answer = self.inner.commit(candidate, key).await;
            if gated && matches!(answer, Ok(Decision::Applied(_))) {
                if let Some(id) = id {
                    let _ = self.gate.landed.try_send(id);
                }
            }
            answer
        })
    }
}

/// The key mutations a [`SlowNthPutKeyStore`] counts once armed, and the one it delays.
struct SlowNthPut {
    armed: std::sync::atomic::AtomicBool,
    delay: std::time::Duration,
    calls: std::sync::atomic::AtomicUsize,
    slow_on_call: usize,
}

/// The served Store's backend with the [`SlowNthPut`]'s nth key mutation after arming delayed.
struct SlowNthPutKeyStore {
    inner: Arc<dyn PersistenceBackend>,
    slow: Arc<SlowNthPut>,
}
impl PersistenceBackend for SlowNthPutKeyStore {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move { self.inner.read(request).await })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move { self.inner.scan(request).await })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            if key_mutation(&candidate) && self.slow.armed.load(std::sync::atomic::Ordering::SeqCst)
            {
                let n = self
                    .slow
                    .calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == self.slow.slow_on_call {
                    tokio::time::sleep(self.slow.delay).await;
                }
            }
            self.inner.commit(candidate, key).await
        })
    }
}

/// The rendezvous a [`BarrierStore`] parks the first key mutation after it is armed at.
struct Barrier {
    armed: std::sync::atomic::AtomicBool,
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

/// The served Store's backend with its first key mutation after arming parked at a [`Barrier`].
struct BarrierStore {
    inner: Arc<dyn PersistenceBackend>,
    barrier: Arc<Barrier>,
}

impl PersistenceBackend for BarrierStore {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn clock(&self, dataset: DatasetId) -> Call<'_, ClockObservation> {
        self.inner.clock(dataset)
    }
    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move { self.inner.read(request).await })
    }
    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move { self.inner.scan(request).await })
    }
    fn commit(
        &self,
        candidate: PreparedCandidate,
        key: busbar_contract::persistence::CommitKey,
    ) -> Call<'_, Decision> {
        Box::pin(async move {
            if key_mutation(&candidate)
                && self
                    .barrier
                    .armed
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let _ = self.barrier.entered.send(());
                loop {
                    let result = self.barrier.release.lock().unwrap().try_recv();
                    match result {
                        Ok(()) => break,
                        Err(std::sync::mpsc::TryRecvError::Empty) => {
                            tokio::time::sleep(std::time::Duration::from_millis(1)).await
                        }
                        Err(_) => panic!("parked native mutation release lost"),
                    }
                }
            }
            self.inner.commit(candidate, key).await
        })
    }
}

#[tokio::test]
async fn an_idempotency_key_survives_a_client_disconnect_mid_mint() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_0A341CDC7FBA";
    const WITNESS: &str =
        "actual root case an_idempotency_key_survives_a_client_disconnect_mid_mint completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "an_idempotency_key_survives_a_client_disconnect_mid_mint-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (entered_tx, mut entered_rx) = tokio::sync::mpsc::channel::<()>(1);
    let (landed_tx, mut landed_rx) = tokio::sync::mpsc::channel::<String>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let gate = Arc::new(KeyGate {
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: std::sync::Mutex::new(Some(release_rx)),
        landed: landed_tx,
    });
    let decorating = Arc::clone(&gate);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(GatedKeyStore {
                    inner,
                    gate: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let addr = served.addr;
    gate.armed.store(true, std::sync::atomic::Ordering::SeqCst);

    let keys_url = format!("http://{addr}/api/v1/admin/keys");
    let post = |client: &reqwest::Client, url: &str| {
        client
            .post(url)
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
            .header("idempotency-key", "dc-1")
            .body(r#"{"name": "disconnector"}"#)
            .send()
    };
    let count_disconnector = |v: &json::Value| -> usize {
        v["items"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|k| k["name"].as_str() == Some("disconnector"))
                    .count()
            })
            .unwrap_or(0)
    };

    let doomed_url = keys_url.clone();
    let doomed = tokio::spawn(async move {
        let client = reqwest::Client::new();
        post(&client, &doomed_url).await
    });

    const RENDEZVOUS_BACKSTOP: std::time::Duration = std::time::Duration::from_secs(60);
    tokio::time::timeout(RENDEZVOUS_BACKSTOP, entered_rx.recv())
        .await
        .expect(
            "waited 60s for the mint to enter the store's put_key and it never did. The request \
             did not get as far as the blocking mint, so there is no mid-mint window to disconnect \
             inside and this test would be asserting nothing.",
        )
        .expect("the gated store was dropped before the mint entered put_key");

    doomed.abort();
    let joined = doomed.await;
    assert!(
        joined.as_ref().is_err_and(|e| e.is_cancelled()),
        "the doomed request must have been cancelled mid-flight; it instead completed, which means \
         the store gate did not hold the mint open and there was no mid-mint disconnect: {:?}",
        joined.map(|r| r.map(|resp| resp.status()))
    );

    let probe = reqwest::Client::new();
    let mid = probe
        .get(&keys_url)
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let mid = json::parse_value(&mid).unwrap();
    assert_eq!(
        count_disconnector(&mid),
        0,
        "the mint must still be parked in put_key at this point, so no key should exist yet; \
         found one already committed, so the disconnect was not mid-mint: {mid:?}"
    );

    release_tx
        .send(())
        .expect("the parked mint hung up on its release channel");
    let committed_id = tokio::time::timeout(RENDEZVOUS_BACKSTOP, landed_rx.recv())
        .await
        .expect(
            "waited 60s after releasing the parked mint and its write never committed. A mint \
             whose client disconnected must still run to completion on the uncancellable blocking \
             task; observed instead: released, then silence.",
        )
        .expect("the gated store was dropped before the released mint could commit");

    let normal_client = reqwest::Client::new();
    let retry = post(&normal_client, &keys_url).await.unwrap();

    assert!(
        matches!(retry.status().as_u16(), 201 | 409),
        "a retry must replay the first answer or refuse the held claim: {}",
        retry.status()
    );
    if retry.status().as_u16() == 201 {
        let replay = json::parse_value(&retry.bytes().await.unwrap()).unwrap();
        assert_eq!(
            replay["id"].as_str(),
            Some(committed_id.as_str()),
            "a cached 201 must name the first committed key, never a second mint"
        );
    }

    let keys = normal_client
        .get(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let keys = json::parse_value(&keys).unwrap();
    let items = keys["items"].as_array().unwrap();
    let disconnector_count = items
        .iter()
        .filter(|k| k["name"].as_str() == Some("disconnector"))
        .count();
    assert_eq!(
        disconnector_count, 1,
        "exactly one key must exist after a client disconnect mid-mint + retry, got: {items:?}"
    );
    assert!(
        items
            .iter()
            .any(|key| key["id"].as_str() == Some(committed_id.as_str())),
        "the one retained key must be the first committed key"
    );

    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_admin_v1_rotate_idempotency_in_flight_is_not_replayed_as_complete() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_4D8BB99A6A3E";
    const WITNESS: &str = "actual root case test_admin_v1_rotate_idempotency_in_flight_is_not_replayed_as_complete completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_admin_v1_rotate_idempotency_in_flight_is_not_replayed_as_complete-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let slow = Arc::new(SlowNthPut {
        armed: std::sync::atomic::AtomicBool::new(false),
        delay: std::time::Duration::from_millis(500),
        calls: std::sync::atomic::AtomicUsize::new(0),
        slow_on_call: 1,
    });
    let decorating = Arc::clone(&slow);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(SlowNthPutKeyStore {
                    inner,
                    slow: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let addr = served.addr;
    slow.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    let client = reqwest::Client::new();

    let keys_url = format!("http://{addr}/api/v1/admin/keys");

    let created = client
        .post(&keys_url)
        .header("authorization", "Bearer admintok")
        .json(&json::json!({"name": "r"}))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let created = json::parse_value(&created).unwrap();
    let id = created["id"].as_str().unwrap().to_string();

    let rotate_url = format!("{keys_url}/{id}/rotate");

    let first_client = client.clone();
    let first_url = rotate_url.clone();
    let first = tokio::spawn(async move {
        first_client
            .post(&first_url)
            .header("authorization", "Bearer admintok")
            .header("idempotency-key", "rot-inflight")
            .send()
            .await
            .unwrap()
    });

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let second = client
        .post(&rotate_url)
        .header("authorization", "Bearer admintok")
        .header("idempotency-key", "rot-inflight")
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status().as_u16(),
        409,
        "a concurrent same-key rotate while the first is still landing must be refused as \
         already-in-flight, not replayed as a completed response: {}",
        second.text().await.unwrap_or_default()
    );

    let first = first.await.unwrap();
    assert_eq!(
        first.status().as_u16(),
        200,
        "the reserving (first) rotation itself must still succeed"
    );

    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_patch_interleaved_with_delete_never_resurrects_key() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_8F35AC2C41FD";
    const WITNESS: &str =
        "actual root case test_patch_interleaved_with_delete_never_resurrects_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_patch_interleaved_with_delete_never_resurrects_key-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let barrier = Arc::new(Barrier {
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let decorating = Arc::clone(&barrier);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(BarrierStore {
                    inner,
                    barrier: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let gov = served
        .current()
        .governance
        .as_ref()
        .expect("the actual root opened governance")
        .clone();
    let (key, _secret) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let addr = served.addr;

    let key_url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);

    barrier
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let patch_url = key_url.clone();
    let patch_task = tokio::spawn(async move {
        reqwest::Client::new()
            .patch(&patch_url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(std::time::Duration::from_secs(30))
    })
    .await
    .unwrap()
    .expect("PATCH must reach the instrumented put_key");

    let delete_url = key_url.clone();
    let delete_task = tokio::spawn(async move {
        reqwest::Client::new()
            .delete(&delete_url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    release_tx.send(()).unwrap();
    let _ = patch_task.await.unwrap();
    let _ = delete_task.await.unwrap();

    let listed = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let listed = json::parse_value(&listed).unwrap();
    assert_eq!(
        listed["items"].as_array().unwrap().len(),
        0,
        "a PATCH must never resurrect a key a concurrent DELETE revoked: {listed}"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test]
async fn test_rotate_interleaved_with_delete_never_resurrects_key() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_0DF8FCDDAA76";
    const WITNESS: &str =
        "actual root case test_rotate_interleaved_with_delete_never_resurrects_key completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_rotate_interleaved_with_delete_never_resurrects_key-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let barrier = Arc::new(Barrier {
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let decorating = Arc::clone(&barrier);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(BarrierStore {
                    inner,
                    barrier: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let gov = served
        .current()
        .governance
        .as_ref()
        .expect("the actual root opened governance")
        .clone();
    let (key, _secret) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let addr = served.addr;

    barrier
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let rotate_url = format!("http://{addr}/api/v1/admin/keys/{}/rotate", key.id);
    let rotate_task = tokio::spawn(async move {
        reqwest::Client::new()
            .post(&rotate_url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(std::time::Duration::from_secs(30))
    })
    .await
    .unwrap()
    .expect("ROTATE must reach the instrumented put_key");

    let delete_url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);
    let delete_task = tokio::spawn(async move {
        reqwest::Client::new()
            .delete(&delete_url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    release_tx.send(()).unwrap();
    let _ = rotate_task.await.unwrap();
    let _ = delete_task.await.unwrap();

    let listed = reqwest::Client::new()
        .get(format!("http://{addr}/api/v1/admin/keys"))
        .header("authorization", "Bearer admintok")
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let listed = json::parse_value(&listed).unwrap();
    assert_eq!(
        listed["items"].as_array().unwrap().len(),
        0,
        "rotate must never resurrect a key a concurrent DELETE revoked: {listed}"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_cancelled_patch_keeps_gate_held_for_full_store_mutation() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_BD958E2FBD26";
    const WITNESS: &str =
        "actual root case test_cancelled_patch_keeps_gate_held_for_full_store_mutation completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "test_cancelled_patch_keeps_gate_held_for_full_store_mutation-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let barrier = Arc::new(Barrier {
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let decorating = Arc::clone(&barrier);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(BarrierStore {
                    inner,
                    barrier: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let gov = served
        .current()
        .governance
        .as_ref()
        .expect("the actual root opened governance")
        .clone();
    let (key, _secret) = gov
        .mint_signed_async(
            NewKeySpec {
                name: "k".to_string(),
                allowed_pools: None,
                group: None,
                labels: Default::default(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap();
    let addr = served.addr;

    let key_url = format!("http://{addr}/api/v1/admin/keys/{}", key.id);

    barrier
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);

    let patch_url = key_url.clone();
    let patch_task = tokio::spawn(async move {
        let _ = reqwest::Client::new()
            .patch(&patch_url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"enabled": false}))
            .send()
            .await;
    });

    tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(std::time::Duration::from_secs(30))
    })
    .await
    .unwrap()
    .expect("PATCH must reach the instrumented put_key");

    patch_task.abort();
    let _ = patch_task.await;

    let delete_url = key_url.clone();
    let delete_task = tokio::spawn(async move {
        reqwest::Client::new()
            .delete(&delete_url)
            .header("authorization", "Bearer admintok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    while std::time::Instant::now() < deadline {
        assert!(
            !delete_task.is_finished(),
            "a cancelled PATCH must keep the EXISTENCE_GATE held for its full blocking mutation; \
             the DELETE must remain blocked on the gate (old async-guard code releases it on \
             cancel)"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    release_tx.send(()).unwrap();
    let del_status = delete_task.await.unwrap();

    assert_eq!(
        del_status, 204,
        "the DELETE runs after the gate frees and revokes the (now-present) key"
    );
    served.stop().await;
    println!("{WITNESS}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_of_another_key_is_not_held_behind_a_patch_parked_in_the_store() {
    const CHILD: &str = "BUSBAR_ADMIN_GATED_950ADA274970";
    const WITNESS: &str = "actual root case a_delete_of_another_key_is_not_held_behind_a_patch_parked_in_the_store completed";
    isolated!(CHILD, WITNESS);
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(
        "a_delete_of_another_key_is_not_held_behind_a_patch_parked_in_the_store-actual-store",
    );
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([9u8; 32])).expect("write the test signing input");
    std::fs::write(&operator_token, "admintok").expect("write the test operator input");
    let plugin_config = crate::root::test_plugins::trusted_config(&directory);
    let operator = crate::distribution::rig::native_admin::bind_operator(&plugin_config);
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key } },
        "store": { "module": module, "settings": settings },
        "advanced": {  },
        "identity-providers": {},
    });
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let barrier = Arc::new(Barrier {
        armed: std::sync::atomic::AtomicBool::new(false),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let decorating = Arc::clone(&barrier);
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(document, plugin_config)
            .decorate_store(move |inner| {
                Arc::new(BarrierStore {
                    inner,
                    barrier: Arc::clone(&decorating),
                })
            }),
    )
    .await;
    let gov = served
        .current()
        .governance
        .as_ref()
        .expect("the actual root opened governance")
        .clone();
    let mint = async |name: &str| {
        gov.mint_signed_async(
            NewKeySpec {
                name: name.to_string(),
                ..Default::default()
            },
            2_000_000_000,
            0,
        )
        .await
        .unwrap()
        .0
    };
    let (parked_key, other_key) = (mint("parked").await, mint("other").await);
    let addr = served.addr;

    let url = |id: &str| format!("http://{addr}/api/v1/admin/keys/{id}");

    barrier
        .armed
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let patch_url = url(&parked_key.id);
    let patch_task = tokio::spawn(async move {
        reqwest::Client::new()
            .patch(&patch_url)
            .header("authorization", "Bearer admintok")
            .json(&json::json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });
    tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(std::time::Duration::from_secs(10))
    })
    .await
    .unwrap()
    .expect("the PATCH reached the instrumented put_key");

    let delete = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        reqwest::Client::new()
            .delete(url(&other_key.id))
            .header("authorization", "Bearer admintok")
            .send(),
    )
    .await;
    release_tx.send(()).unwrap();
    let patch_status = patch_task.await.unwrap();
    let delete_status = delete
        .expect("a DELETE of another key waited on a PATCH parked in the store")
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(delete_status, 204);
    assert_eq!(patch_status, 200);
    served.stop().await;
    println!("{WITNESS}");
}

fn identity_key(address: &Address) -> bool {
    address.namespace == *b"busbar.identity1" && address.key.first() == Some(&b'K')
}
fn key_mutation(candidate: &PreparedCandidate) -> bool {
    candidate.candidate().mutations.iter().any(|m| match m {
        Mutation::Put { address, .. } | Mutation::Delete(address) => identity_key(address),
        _ => false,
    })
}
